//! Initiator-side deadlines. Nonblocking pipes keep a large write from
//! blocking past poll readiness. Local disk work is outside the I/O wait.
use super::{Attempt, control};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    process::{Child, ChildStdin, ChildStdout},
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stage {
    Greeting,
    Response,
    Transfer,
    Shutdown,
}
impl Stage {
    fn seconds(self) -> u64 {
        match self {
            Self::Greeting | Self::Response => 30,
            Self::Transfer => 120,
            Self::Shutdown => 5,
        }
    }
    fn timeout(self) -> io::Error {
        let label = match self {
            Self::Greeting => "SSH greeting",
            Self::Response => "response or progress",
            Self::Transfer => "transfer progress",
            Self::Shutdown => "SSH shutdown",
        };
        let message = format!("{label} timeout after {}s", self.seconds());
        let _ = writeln!(io::stderr(), "xfer: {message}");
        io::Error::new(io::ErrorKind::TimedOut, message)
    }
}
type Clock = Rc<Cell<(Stage, Instant)>>;
fn begin(clock: &Clock, stage: Stage) {
    clock.set((stage, Instant::now() + Duration::from_secs(stage.seconds())))
}

struct Pipe<T> {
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
                return Err(stage.timeout());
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
pub struct Output(Pipe<ChildStdin>);
impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.clock.get().0 == Stage::Transfer {
            begin(&self.0.clock, Stage::Transfer)
        }
        self.0.perform(libc::POLLOUT, |p| p.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub struct Input {
    pipe: Pipe<ChildStdout>,
    decoder: Option<control::progress::Decoder>,
    received: usize,
}
impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let clock = self.pipe.clock.clone();
        if clock.get().0 == Stage::Transfer {
            begin(&clock, Stage::Transfer)
        }
        let n = if let Some(decoder) = &mut self.decoder {
            decoder.read(&mut self.pipe, buf, || begin(&clock, Stage::Transfer))?
        } else {
            self.pipe.read(buf)?
        };
        self.received += n;
        // Legacy and import streams start directly with the 10-byte greeting.
        // Record streams have already agreed on their outer greeting. Their
        // inner control hello plus the bound status reply occupy 10+45 bytes.
        match clock.get().0 {
            Stage::Greeting if self.received == 10 => begin(&clock, Stage::Response),
            Stage::Response if self.received >= 55 => begin(&clock, Stage::Transfer),
            _ => {}
        }
        Ok(n)
    }
}

pub fn open(
    alias: &str,
    request: Option<(control::progress::Transfer, Attempt)>,
) -> io::Result<(Child, Input, Output)> {
    let clock = Rc::new(Cell::new((Stage::Greeting, Instant::now())));
    begin(&clock, Stage::Greeting);
    let mut child = super::ssh(alias)?;
    let result = (|| {
        let mut pipe = Pipe::new(child.stdout.take().unwrap(), &clock)?;
        let mut output = Output(Pipe::new(child.stdin.take().unwrap(), &clock)?);
        let decoder = if let Some((transfer, attempt)) = request {
            control::progress::start(&mut pipe, &mut output, transfer)?;
            begin(&clock, Stage::Response);
            Some(control::progress::Decoder::new(attempt))
        } else {
            None
        };
        Ok((
            Input {
                pipe,
                decoder,
                received: 0,
            },
            output,
        ))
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
        if !success || input.decoder.is_some_and(|d| !d.at_boundary()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        begin(&input.pipe.clock, Stage::Shutdown);
        if input.pipe.read(&mut [0])? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("SSH agent failed"))
                };
            }
            let remaining = input
                .pipe
                .clock
                .get()
                .1
                .saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Stage::Shutdown.timeout());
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
        let clock = Rc::new(Cell::new((
            Stage::Greeting,
            Instant::now() + Duration::from_millis(20),
        )));
        let mut pipe = Pipe::new(socket, &clock)?;
        let read = pipe
            .perform(libc::POLLIN, |s| s.read(&mut [0]))
            .unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::TimedOut);
        let bytes = [1; 65536];
        while pipe.inner.write(&bytes).is_ok() {}
        clock.set((Stage::Transfer, Instant::now() + Duration::from_millis(20)));
        let write = pipe
            .perform(libc::POLLOUT, |s| s.write(&bytes))
            .unwrap_err();
        assert_eq!(write.kind(), io::ErrorKind::TimedOut);
        assert_eq!(write.to_string(), "transfer progress timeout after 120s");
        Ok(())
    }
}
