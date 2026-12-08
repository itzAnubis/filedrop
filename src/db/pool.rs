use rusqlite::Connection;
use std::{
    ops::{Deref, DerefMut},
    sync::{Arc, Condvar, Mutex},
};

/// A small SQLite connection pool. Each guard owns one connection and returns
/// it to the pool on drop. `:memory:` databases use a single shared connection.
#[derive(Clone)]
pub struct DbPool {
    inner: Arc<DbPoolInner>,
}

struct DbPoolInner {
    path: Option<String>,
    max_size: usize,
    state: Mutex<PoolState>,
    available: Condvar,
}

struct PoolState {
    idle: Vec<Connection>,
    total: usize,
}

#[derive(Debug)]
pub struct DbPoolError;

impl std::fmt::Display for DbPoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "database pool is poisoned")
    }
}

impl std::error::Error for DbPoolError {}

pub struct DbGuard<'a> {
    inner: &'a DbPoolInner,
    conn: Option<Connection>,
}

impl Deref for DbGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.conn.as_ref().expect("pooled connection")
    }
}

impl DerefMut for DbGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.conn.as_mut().expect("pooled connection")
    }
}

impl Drop for DbGuard<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let mut state = match self.inner.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.idle.push(conn);
        self.inner.available.notify_one();
    }
}

impl DbPool {
    /// Creates a pool for a file-backed database. `initial` is reused as the
    /// first pooled connection.
    pub fn new(path: &str, initial: Connection, max_size: usize) -> Self {
        Self {
            inner: Arc::new(DbPoolInner {
                path: Some(path.to_string()),
                max_size: max_size.max(1),
                state: Mutex::new(PoolState {
                    idle: vec![initial],
                    total: 1,
                }),
                available: Condvar::new(),
            }),
        }
    }

    /// Creates a single-connection pool, required for `:memory:` databases.
    #[cfg(test)]
    pub fn single(initial: Connection) -> Self {
        Self {
            inner: Arc::new(DbPoolInner {
                path: None,
                max_size: 1,
                state: Mutex::new(PoolState {
                    idle: vec![initial],
                    total: 1,
                }),
                available: Condvar::new(),
            }),
        }
    }

    /// Returns `(idle, total, max)` connection counts.
    pub fn stats(&self) -> (usize, usize, usize) {
        match self.inner.state.lock() {
            Ok(state) => (state.idle.len(), state.total, self.inner.max_size),
            Err(poisoned) => {
                let state = poisoned.into_inner();
                (state.idle.len(), state.total, self.inner.max_size)
            }
        }
    }

    pub fn lock(&self) -> Result<DbGuard<'_>, DbPoolError> {
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| DbPoolError)?;

        loop {
            if let Some(conn) = state.idle.pop() {
                return Ok(DbGuard {
                    inner: &self.inner,
                    conn: Some(conn),
                });
            }

            if state.total < self.inner.max_size
                && let Some(path) = &self.inner.path
            {
                state.total += 1;
                drop(state);
                match super::open_db(path) {
                    Ok(conn) => {
                        return Ok(DbGuard {
                            inner: &self.inner,
                            conn: Some(conn),
                        });
                    }
                    Err(_) => {
                        let mut state = match self.inner.state.lock() {
                            Ok(state) => state,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        state.total -= 1;
                        self.inner.available.notify_one();
                        return Err(DbPoolError);
                    }
                }
            }

            state = match self.inner.available.wait(state) {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}
