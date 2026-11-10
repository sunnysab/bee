//! Service-owned tasks whose unclaimed outputs remain part of shutdown.

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::task::{AbortHandle, JoinError};
use tokio_util::task::{AbortOnDropHandle, TaskTracker, task_tracker::TaskTrackerToken};

/// Keep this field order: an unclaimed value must be dropped before its tracking token.
#[derive(Debug)]
struct TaskOutput<T> {
    value: T,
    _token: Option<TaskTrackerToken>,
}

#[derive(Debug)]
pub(crate) struct Task<T> {
    inner: AbortOnDropHandle<TaskOutput<T>>,
}

impl<T> Task<T> {
    pub(crate) fn abort_handle(&self) -> AbortHandle {
        self.inner.abort_handle()
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.inner.is_finished()
    }
}

impl<T> Future for Task<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.inner)
            .poll(cx)
            .map(|result| result.map(|output| output.value))
    }
}

pub(crate) fn spawn<F>(future: F, tasks: Option<&TaskTracker>) -> Task<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    // Register both lifetimes before spawning, including cancellation before the first poll.
    let token = tasks.map(TaskTracker::token);
    let future = async move {
        TaskOutput {
            value: future.await,
            _token: token,
        }
    };
    let handle = match tasks {
        Some(tasks) => tokio::spawn(tasks.track_future(future)),
        None => tokio::spawn(future),
    };
    Task {
        inner: AbortOnDropHandle::new(handle),
    }
}
