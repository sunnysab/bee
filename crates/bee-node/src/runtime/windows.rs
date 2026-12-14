//! Windows socket readiness for the synchronous transport operations.
use std::{
    io::{self, Read, Write},
    ops::Deref,
    os::windows::io::{AsRawSocket, RawSocket},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    thread::JoinHandle,
};
use tokio::io::Interest;

#[repr(C)]
struct PollFd {
    socket: usize,
    events: i16,
    revents: i16,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fds: *mut PollFd, count: u32, timeout: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

const READ: i16 = 0x0100;
const WRITE: i16 = 0x0010;
const ERROR: i16 = 0x0007;

mod sealed {
    pub trait Socket {}
    impl Socket for std::net::UdpSocket {}
    impl Socket for std::net::TcpStream {}
    impl Socket for std::net::TcpListener {}
}

pub trait Socket: AsRawSocket + sealed::Socket + Send + 'static {
    fn duplicate(&self) -> io::Result<Self>
    where
        Self: Sized;
}
macro_rules! socket {
    ($($ty:ty),*) => {$(
        impl Socket for $ty {
            fn duplicate(&self) -> io::Result<Self> { self.try_clone() }
        }
    )*};
}
socket!(
    std::net::UdpSocket,
    std::net::TcpStream,
    std::net::TcpListener
);

#[derive(Default)]
struct Direction {
    ready: bool,
    armed: bool,
    waker: Option<Waker>,
}
#[derive(Default)]
struct State {
    read: Direction,
    write: Direction,
    error: Option<i32>,
    stop: bool,
}
type Shared = Arc<(Mutex<State>, Condvar)>;

struct Registration {
    shared: Shared,
    thread: Option<JoinHandle<()>>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        let (lock, changed) = &*self.shared;
        lock.lock().unwrap().stop = true;
        changed.notify_one();
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

/// Owns a socket and lazily starts a cancellable readiness waiter.
pub struct Io<T: Socket> {
    inner: T,
    generation: u64,
    #[cfg(all(feature = "connectivity-dht", feature = "connectivity-mapping"))]
    lifetime: Arc<()>,
    registration: Option<Registration>,
}
impl<T: Socket> std::fmt::Debug for Io<T>
where
    T: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Io")
            .field("inner", &self.inner)
            .field("generation", &self.generation)
            .finish()
    }
}
impl<T: Socket> Io<T> {
    pub(crate) fn new(inner: T) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let generation = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(generation != u64::MAX, "descriptor generation exhausted");
        Self {
            inner,
            generation,
            #[cfg(all(feature = "connectivity-dht", feature = "connectivity-mapping"))]
            lifetime: Arc::new(()),
            registration: None,
        }
    }
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
    #[cfg(all(feature = "connectivity-dht", feature = "connectivity-mapping"))]
    pub(crate) fn lifetime(&self) -> std::sync::Weak<()> {
        Arc::downgrade(&self.lifetime)
    }

    fn register(&mut self) -> io::Result<&Registration> {
        if self.registration.is_none() {
            let socket = self.inner.duplicate()?;
            let shared: Shared = Arc::default();
            let waiter = Arc::clone(&shared);
            let thread = std::thread::Builder::new()
                .name("bee-socket-ready".into())
                .spawn(move || {
                    let (lock, changed) = &*waiter;
                    loop {
                        let mut state = lock.lock().unwrap();
                        while !state.stop && !state.read.armed && !state.write.armed {
                            state = changed.wait(state).unwrap();
                        }
                        if state.stop {
                            break;
                        }
                        let events = (if state.read.armed { READ } else { 0 })
                            | (if state.write.armed { WRITE } else { 0 });
                        drop(state);
                        let mut fd = PollFd {
                            socket: socket.as_raw_socket() as usize,
                            events,
                            revents: 0,
                        };
                        // SAFETY: fd points to a single valid WSAPOLLFD and the cloned socket stays alive in this thread.
                        let result = unsafe { WSAPoll(&mut fd, 1, 0) };
                        // SAFETY: WSAGetLastError reads the calling thread's Winsock error.
                        let error = (result < 0).then(|| unsafe { WSAGetLastError() });
                        let mut state = lock.lock().unwrap();
                        if state.stop {
                            break;
                        }
                        if let Some(error) = error {
                            state.error = Some(error);
                        }
                        let failed = state.error.is_some();
                        let mut wakes = Vec::new();
                        let State { read, write, .. } = &mut *state;
                        for (direction, flag) in [(read, READ), (write, WRITE)] {
                            if direction.armed && (failed || fd.revents & (flag | ERROR) != 0) {
                                direction.armed = false;
                                direction.ready = !failed;
                                if let Some(waker) = direction.waker.take() {
                                    wakes.push(waker);
                                }
                            }
                        }
                        if result == 0 && !state.stop {
                            let (next, _) = changed
                                .wait_timeout(state, std::time::Duration::from_millis(10))
                                .unwrap();
                            state = next;
                        }
                        drop(state);
                        for waker in wakes {
                            waker.wake();
                        }
                        if failed {
                            break;
                        }
                    }
                })?;
            self.registration = Some(Registration {
                shared,
                thread: Some(thread),
            });
        }
        Ok(self.registration.as_ref().expect("registered socket"))
    }
    fn poll(&mut self, cx: &mut Context<'_>, read: bool) -> Poll<io::Result<()>> {
        let registration = self.register()?;
        let (lock, changed) = &*registration.shared;
        let mut state = lock.lock().unwrap();
        if let Some(error) = state.error {
            return Poll::Ready(Err(io::Error::from_raw_os_error(error)));
        }
        let direction = if read {
            &mut state.read
        } else {
            &mut state.write
        };
        direction.waker = Some(cx.waker().clone());
        if direction.ready {
            return Poll::Ready(Ok(()));
        }
        direction.armed = true;
        changed.notify_one();
        Poll::Pending
    }
    pub(crate) fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, true)
    }
    pub(crate) fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, false)
    }
    pub(crate) fn try_io<R>(
        &self,
        interest: Interest,
        operation: impl FnOnce(&T) -> io::Result<R>,
    ) -> io::Result<R> {
        let result = operation(&self.inner);
        if result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            && let Some(registration) = &self.registration
        {
            let (lock, changed) = &*registration.shared;
            let mut state = lock.lock().unwrap();
            let State { read, write, .. } = &mut *state;
            for (selected, direction) in [
                (interest.is_readable(), read),
                (interest.is_writable(), write),
            ] {
                if selected {
                    direction.ready = false;
                    direction.armed = direction.waker.is_some();
                }
            }
            changed.notify_one();
        }
        result
    }
    pub(crate) fn try_core<R>(
        &self,
        interest: Interest,
        operation: impl FnOnce(&T) -> bee_core::Result<R>,
    ) -> bee_core::Result<R> {
        self.try_io(interest, |inner| match operation(inner) {
            Err(bee_core::Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                Err(error)
            }
            result => Ok(result),
        })?
    }
}
impl<T: Socket> From<T> for Io<T> {
    fn from(inner: T) -> Self {
        Self::new(inner)
    }
}
impl<T: Socket> Deref for Io<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}
impl<T: Socket> AsRawSocket for Io<T> {
    fn as_raw_socket(&self) -> RawSocket {
        self.inner.as_raw_socket()
    }
}
impl<T: Socket> Read for Io<T>
where
    for<'a> &'a T: Read,
{
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.try_io(Interest::READABLE, |mut socket| socket.read(bytes))
    }
}
impl<T: Socket> Write for Io<T>
where
    for<'a> &'a T: Write,
{
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.try_io(Interest::WRITABLE, |mut socket| socket.write(bytes))
    }
    fn flush(&mut self) -> io::Result<()> {
        (&self.inner).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::poll_fn,
        net::{TcpListener, TcpStream, UdpSocket},
        time::Duration,
    };

    #[tokio::test]
    async fn udp_readiness_and_rebind() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap();
        let mut io = Io::new(socket);
        let generation = io.generation();
        let mut buffer = [0; 8];
        assert_eq!(
            io.try_io(Interest::READABLE, |socket| socket.recv(&mut buffer))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ready = poll_fn(|cx| io.poll_read_ready(cx));
        let sender_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            sender.send_to(b"bee", address).unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), ready)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            io.try_io(Interest::READABLE, |socket| socket.recv(&mut buffer))
                .unwrap(),
            3
        );
        assert_eq!(&buffer[..3], b"bee");
        sender_thread.join().unwrap();
        drop(io);
        let replacement = Io::new(UdpSocket::bind(address).unwrap());
        assert_ne!(generation, replacement.generation());
    }

    #[tokio::test]
    async fn tcp_read_write_and_would_block() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut stream = Io::new(stream);
        let mut buffer = [0; 2];
        assert_eq!(
            stream.read(&mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        client.write_all(b"bee").unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| stream.poll_read_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.read(&mut buffer).unwrap(), 2);
        assert_eq!(&buffer, b"be");
        assert_eq!(stream.read(&mut buffer).unwrap(), 1);
        tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| stream.poll_write_ready(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(stream.write(b"ok").unwrap(), 2);
        client.read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"ok");
    }
}
