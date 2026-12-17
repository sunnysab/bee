//! Shared single-thread Tokio executor and lazy registration of owned nonblocking descriptors.
#[cfg(any(test, target_os = "linux", windows))]
use std::{
    future::pending,
    sync::{LazyLock, mpsc},
};
#[cfg(any(test, target_os = "linux", windows))]
use tokio::runtime::Handle;

/// Async hosts keep their executor; synchronous consumers share one fallback executor.
///
/// Linux 服务面与 Windows 控制客户端共用此执行器；Android 运行时尚未接入。
#[cfg(any(test, target_os = "linux", windows))]
pub fn handle() -> Handle {
    if let Ok(handle) = Handle::try_current() {
        return handle;
    }
    static HANDLE: LazyLock<Handle> = LazyLock::new(|| {
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("mesh-runtime".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .max_blocking_threads(8)
                    .build();
                match runtime {
                    Ok(runtime) => {
                        if sender.send(Ok(runtime.handle().clone())).is_ok() {
                            runtime.block_on(pending::<()>());
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(Err(error));
                    }
                }
            })
            .expect("failed to start Mesh executor");
        receiver
            .recv()
            .expect("Mesh executor exited during startup")
            .expect("failed to initialize Mesh executor")
    });
    HANDLE.clone()
}

#[cfg(unix)]
mod descriptor {
    use std::{
        io::{self, Read, Write},
        ops::Deref,
        os::fd::{AsRawFd, RawFd},
        task::{Context, Poll},
    };
    use tokio::io::{Interest, unix::AsyncFd};

    mod sealed {
        pub trait Descriptor {}
        impl Descriptor for std::fs::File {}
        impl Descriptor for std::net::UdpSocket {}
        #[cfg(target_os = "linux")]
        impl Descriptor for netlink_sys::Socket {}
        impl Descriptor for std::net::TcpStream {}
        impl Descriptor for std::net::TcpListener {}
    }

    #[allow(private_bounds)]
    pub trait Descriptor: AsRawFd + sealed::Descriptor {
        const INTEREST: Interest = Interest::READABLE.add(Interest::WRITABLE);
    }
    impl Descriptor for std::fs::File {}
    impl Descriptor for std::net::UdpSocket {
        // UDP 发送同步返回结果；订阅可写会在每次发送后无谓地唤醒事件线程。
        const INTEREST: Interest = Interest::READABLE;
    }
    #[cfg(target_os = "linux")]
    impl Descriptor for netlink_sys::Socket {
        const INTEREST: Interest = Interest::READABLE;
    }
    impl Descriptor for std::net::TcpStream {}
    impl Descriptor for std::net::TcpListener {}

    /// Owns exactly one descriptor. Registration is deferred so deterministic sync tests
    /// need no executor; deregistration and descriptor closure always happen together.
    #[derive(Debug)]
    pub struct Io<T: Descriptor> {
        generation: u64,
        lifetime: std::sync::Arc<()>,
        plain: Option<T>,
        registered: Option<AsyncFd<T>>,
    }

    impl<T: Descriptor> Io<T> {
        pub fn new(inner: T) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let generation = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert!(generation != u64::MAX, "descriptor generation exhausted");
            Self {
                generation,
                lifetime: std::sync::Arc::new(()),
                plain: Some(inner),
                registered: None,
            }
        }

        pub fn generation(&self) -> u64 {
            self.generation
        }

        /// A non-owning fence which expires when this exact descriptor is dropped.
        pub fn lifetime(&self) -> std::sync::Weak<()> {
            std::sync::Arc::downgrade(&self.lifetime)
        }

        fn register(&mut self) -> io::Result<&mut AsyncFd<T>> {
            if self.registered.is_none() {
                let inner = self.plain.take().expect("owned descriptor");
                // SAFETY: the sealed descriptor types own a stable FD; Io exposes no
                // mutable replacement, and AsyncFd deregisters before dropping that owner.
                match unsafe { AsyncFd::register_with_interest(inner, T::INTEREST) } {
                    Ok(registered) => self.registered = Some(registered),
                    Err(error) => {
                        let (inner, error) = error.into_parts();
                        self.plain = Some(inner);
                        return Err(error);
                    }
                }
            }
            Ok(self.registered.as_mut().expect("registered descriptor"))
        }

        pub fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.register()?
                .poll_read_ready(cx)
                .map(|result| result.map(|_| ()))
        }

        pub fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.register()?
                .poll_write_ready(cx)
                .map(|result| result.map(|_| ()))
        }

        pub fn try_io<R>(
            &self,
            interest: Interest,
            operation: impl FnOnce(&T) -> io::Result<R>,
        ) -> io::Result<R> {
            if interest.is_writable() && !T::INTEREST.is_writable() {
                return operation(self);
            }
            match &self.registered {
                Some(registered) => {
                    let mut operation = Some(operation);
                    let result = registered.try_io(interest, |inner| {
                        operation.take().expect("one I/O attempt")(inner)
                    });
                    // Sync protocol calls may precede the reactor's initial readiness event.
                    if result
                        .as_ref()
                        .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
                        && let Some(operation) = operation
                    {
                        return operation(registered.get_ref());
                    }
                    result
                }
                None => operation(self),
            }
        }

        pub fn try_core<R>(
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

    impl<T: Descriptor> From<T> for Io<T> {
        fn from(inner: T) -> Self {
            Self::new(inner)
        }
    }

    impl<T: Descriptor> Deref for Io<T> {
        type Target = T;
        fn deref(&self) -> &T {
            match &self.registered {
                Some(registered) => registered.get_ref(),
                None => self.plain.as_ref().expect("owned descriptor"),
            }
        }
    }

    impl<T: Descriptor> AsRawFd for Io<T> {
        fn as_raw_fd(&self) -> RawFd {
            self.deref().as_raw_fd()
        }
    }

    impl<T: Read + Descriptor> Read for Io<T> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            match &mut self.registered {
                Some(registered) => {
                    registered.try_io_mut(Interest::READABLE, |inner| inner.read(bytes))
                }
                None => self.plain.as_mut().expect("owned descriptor").read(bytes),
            }
        }
    }

    impl<T: Write + Descriptor> Write for Io<T> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match &mut self.registered {
                Some(registered) => {
                    registered.try_io_mut(Interest::WRITABLE, |inner| inner.write(bytes))
                }
                None => self.plain.as_mut().expect("owned descriptor").write(bytes),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            match &mut self.registered {
                Some(registered) => registered.get_mut().flush(),
                None => self.plain.as_mut().expect("owned descriptor").flush(),
            }
        }
    }
}

#[cfg(unix)]
pub use descriptor::{Descriptor, Io};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Io, Socket};
#[cfg(windows)]
pub mod win_net;
