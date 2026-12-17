//! Scoped installation checkpoints for deterministic unit-test faults only.
use crate::Node;
use bee_core::{PathId, Result};
use std::cell::RefCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    PathRandom,
    RequestRandom,
    RequestSigned,
}

type Callback = dyn FnOnce(&mut Node, Option<PathId>) -> Result<()>;

struct Hook {
    stage: Stage,
    callback: Box<Callback>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

#[cfg(target_os = "linux")]
pub(crate) fn with<T>(
    stage: Stage,
    callback: impl FnOnce(&mut Node, Option<PathId>) -> Result<()> + 'static,
    operation: impl FnOnce() -> T,
) -> T {
    ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        assert!(active.is_none(), "installation hook already active");
        *active = Some(Hook {
            stage,
            callback: Box::new(callback),
        });
    });
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            ACTIVE.with(|active| {
                active.borrow_mut().take();
            });
        }
    }
    let _reset = Reset;
    operation()
}

pub(crate) fn run(stage: Stage, node: &mut Node, path: Option<PathId>) -> Result<()> {
    let hook = ACTIVE.with(|active| {
        let mut active = active.borrow_mut();
        if active.as_ref().is_some_and(|hook| hook.stage == stage) {
            active.take()
        } else {
            None
        }
    });
    // Release the thread-local borrow before invoking a callback that can reenter Node.
    if let Some(hook) = hook {
        (hook.callback)(node, path)?;
    }
    Ok(())
}
