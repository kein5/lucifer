//! Initiator-side deadlines. Nonblocking pipes keep a large write from
//! blocking past poll readiness. Local disk work is outside the I/O wait.
use super::{Attempt, control};
use lucifer_xfer::ssh::{
    Stage,
    records::{self, Clock},
};
use std::{
    io::{self, Read, Write},
    os::fd::AsRawFd,
    process::{Child, ChildStdin, ChildStdout},
    time::{Duration, Instant},
};

fn timeout(stage: Stage) -> io::Error {
    let error = stage.timeout();
    let _ = writeln!(io::stderr(), "xfer: {error}");
    error
}

pub struct Pipe<T> {
    inner: T,
    clock: Clock,
}
impl<T: AsRawFd> Pipe<T> {
    fn new(inner: T, clock: &Clock) -> io::Result<Self> {
        // SAFETY: these are private child pipes with a live descriptor.
        if unsafe { libc::fcntl(inner.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            inner,
            clock: clock.clone(),
        })
    }
    fn perform(
        &mut self,
        events: i16,
        mut op: impl FnMut(&mut T) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            let (stage, end) = self.clock.get();
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout(stage));
            }
            match op(&mut self.inner) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                other => return other,
            }
            let mut fd = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: fd is a live, writable single-element poll array.
            if unsafe { libc::poll(&mut fd, 1, remaining.as_millis().max(1) as i32) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}
impl Read for Pipe<ChildStdout> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.perform(libc::POLLIN, |p| p.read(buf))
    }
}
impl Write for Pipe<ChildStdin> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.perform(libc::POLLOUT, |p| p.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub type Input = records::Input<Pipe<ChildStdout>>;
pub type Output = records::Output<Pipe<ChildStdin>>;

pub fn open(
    alias: &str,
    request: Option<(control::progress::Transfer, Attempt)>,
) -> io::Result<(Child, Input, Output)> {
    let clock = Clock::new(Stage::Greeting, Stage::Greeting.deadline());
    let mut child = super::ssh(alias)?;
    let result = (|| {
        let pipe = Pipe::new(child.stdout.take().unwrap(), &clock)?;
        let output = Pipe::new(child.stdin.take().unwrap(), &clock)?;
        clock.open(pipe, output, request)
    })();
    match result {
        Ok((input, output)) => Ok((child, input, output)),
        Err(e) => {
            terminate(child);
            Err(e)
        }
    }
}

fn terminate(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

pub fn finish(mut child: Child, mut input: Input, success: bool) -> io::Result<()> {
    let result = (|| {
        if !success {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let shutdown = input.check_eof()?;
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("SSH agent failed"))
                };
            }
            let remaining = shutdown.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout(Stage::Shutdown));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    })();
    if result.is_err() {
        terminate(child)
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn silent_read_and_full_write_obey_the_same_absolute_limit() -> io::Result<()> {
        let (socket, _peer) = UnixStream::pair()?;
        let clock = Clock::new(Stage::Greeting, Instant::now() + Duration::from_millis(20));
        let mut pipe = Pipe::new(socket, &clock)?;
        let read = pipe
            .perform(libc::POLLIN, |s| s.read(&mut [0]))
            .unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::TimedOut);
        let bytes = [1; 65536];
        while pipe.inner.write(&bytes).is_ok() {}
        pipe.clock = Clock::new(Stage::Transfer, Instant::now() + Duration::from_millis(20));
        let write = pipe
            .perform(libc::POLLOUT, |s| s.write(&bytes))
            .unwrap_err();
        assert_eq!(write.kind(), io::ErrorKind::TimedOut);
        assert_eq!(write.to_string(), "transfer progress timeout after 120s");
        Ok(())
    }
}
