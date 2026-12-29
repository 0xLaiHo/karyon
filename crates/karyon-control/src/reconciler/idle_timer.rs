//! A Linux timerfd wakes the service reconciler and group commit coordinator at sub-ms deadlines.
//! Tokio's millisecond timer wheel can add several milliseconds under WSL2.
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
use tokio::{io::unix::AsyncFd, time::Instant};

pub(super) struct IdleTimer(AsyncFd<OwnedFd>);

impl IdleTimer {
    pub fn new() -> io::Result<Self> {
        // SAFETY: timerfd_create accepts scalar clock/flag arguments and returns a new owned fd.
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_CLOEXEC | libc::TFD_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: timerfd_create returned a fresh fd. Its sole owner lives inside
        // AsyncFd and the fd remains valid and stable throughout registration.
        Ok(Self(unsafe {
            AsyncFd::register(OwnedFd::from_raw_fd(fd))?
        }))
    }
    pub async fn wait_until(&self, deadline: Instant) -> io::Result<()> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        let timer = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: remaining.as_secs() as _,
                tv_nsec: remaining.subsec_nanos() as _,
            },
        };
        // SAFETY: the timer is initialized, and no prior timer state is requested.
        if unsafe { libc::timerfd_settime(self.0.as_raw_fd(), 0, &timer, std::ptr::null_mut()) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        loop {
            let mut ready = self.0.readable().await?;
            match ready.try_io(|fd| {
                let mut expirations = 0u64;
                // SAFETY: read writes at most eight bytes to an initialized u64.
                let n = unsafe {
                    libc::read(
                        fd.as_raw_fd(),
                        std::ptr::addr_of_mut!(expirations).cast(),
                        std::mem::size_of::<u64>(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}
