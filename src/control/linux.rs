use super::*;
use crate::agent::{AuthenticatedPush, Prepared, PushError};

#[derive(Debug)]
pub enum AgentError {
    Exchange(io::Error),
    Prepare(PrepareError),
    Transfer(StdioError),
    Push(PushError),
}

impl From<io::Error> for AgentError {
    fn from(error: io::Error) -> Self {
        Self::Exchange(error)
    }
}

/// Read configuration only over an authenticated, explicitly selected SSH connection.
pub fn fetch(
    input: &mut impl Read,
    output: &mut impl Write,
) -> io::Result<crate::agent::setup::Configuration> {
    use crate::agent::{Access, setup::Configuration};
    write_frame(output, IMPORT)?;
    check_hello(&read_frame(input)?, IMPORT)?;
    let frame = read_frame(input)?;
    let Some((&mode, raw)) = frame.split_first() else {
        return Err(invalid("empty configuration"));
    };
    let access = match mode {
        1 => Access::Read,
        2 => Access::Create,
        3 => Access::ReadCreate,
        _ => return Err(invalid("invalid access")),
    };
    Ok(Configuration {
        access,
        ids: PushPrincipals::decode(raw)?,
    })
}

pub fn serve(input: impl Read, output: impl Write) -> Result<(), AgentError> {
    serve_from(input, output, open_account_directory)
}

pub(crate) fn serve_from(
    mut input: impl Read,
    output: impl Write,
    account: impl FnOnce() -> io::Result<std::fs::File>,
) -> Result<(), AgentError> {
    let hello = read_frame(&mut input)?;
    serve_hello(input, output, account, &hello)
}

pub(super) fn serve_hello(
    mut input: impl Read,
    mut output: impl Write,
    account: impl FnOnce() -> io::Result<std::fs::File>,
    hello: &[u8],
) -> Result<(), AgentError> {
    let feature = match hello {
        h if h == IMPORT => IMPORT,
        h if h == inspect::HELLO => inspect::HELLO,
        h if h == PULL_HELLO => PULL_HELLO,
        h if h == PUSH_HELLO => PUSH_HELLO,
        h if h == HASH_PUSH_HELLO => HASH_PUSH_HELLO,
        _ => HELLO,
    };
    write_frame(&mut output, feature)?;
    check_hello(hello, feature)?;
    if feature == IMPORT {
        use crate::agent::{Access, setup};
        let config = setup::inspect(&account()?)?;
        let mut frame = vec![match config.access {
            Access::Read => 1,
            Access::Create => 2,
            Access::ReadCreate => 3,
        }];
        frame.extend(config.ids.initiator);
        frame.extend(config.ids.agent);
        write_frame(&mut output, &frame)?;
        return Ok(());
    }
    let request = read_frame(&mut input)?;
    if feature == inspect::HELLO {
        return Ok(inspect::serve(&request, &mut output, account)?);
    }
    let request =
        CopyRequest::decode(&request, feature).ok_or_else(|| invalid("malformed request"))?;
    serve_request(input, output, account, feature, request)
}

pub(super) fn serve_request(
    mut input: impl Read,
    mut output: impl Write,
    account: impl FnOnce() -> io::Result<std::fs::File>,
    feature: &[u8; 6],
    request: CopyRequest<'_>,
) -> Result<(), AgentError> {
    let direction = match (feature, request.operation) {
        (PULL_HELLO, Operation::Pull) => Direction::Pull,
        (PUSH_HELLO | HASH_PUSH_HELLO, Operation::Push | Operation::QueryPush) => Direction::Push,
        _ => {
            write_frame(&mut output, &reply(request.attempt, UNSUPPORTED))?;
            return Ok(());
        }
    };
    let configuration = |e| AgentError::Prepare(PrepareError::Io(e));
    let mut refuse = |code| write_frame(&mut output, &reply(request.attempt, code));
    let directory = match account() {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            refuse(NO_ACCOUNT)?;
            return Err(configuration(e));
        }
        result => result.map_err(configuration)?,
    };
    if crate::linux::lookup(&directory, c"root", libc::O_DIRECTORY)
        .is_ok_and(|root| crate::linux::validate_directory(&root).is_err())
    {
        refuse(INVALID_ROOT)?;
        return Err(configuration(ErrorKind::PermissionDenied.into()));
    }
    let root = AgentRoot::from_account(&directory).map_err(configuration)?;
    let prepared = root.prepare(direction, request.name);
    if direction == Direction::Push
        && matches!(&prepared,Err(PrepareError::Io(e)) if e.kind()==ErrorKind::NotFound)
    {
        refuse(NO_PARENT)?;
    }
    match prepared.map_err(AgentError::Prepare)? {
        Prepared::Pull(source) => {
            write_frame(&mut output, &reply(request.attempt, ACCEPTED))?;
            source
                .serve_pull_over_stdio(request.attempt, 2, 3, &mut input, &mut output)
                .map_err(AgentError::Transfer)
        }
        Prepared::Push(destination) => {
            let principals = PushPrincipals::from_account(&directory).map_err(configuration)?;
            write_frame(&mut output, &reply(request.attempt, ACCEPTED))?;
            let push = AuthenticatedPush {
                initiator: &principals.initiator,
                agent: &principals.agent,
                expected: request.expected,
            };
            let attempt = request.attempt;
            match request.operation {
                Operation::QueryPush => {
                    push.answer_query_over_stdio(destination, attempt, &mut input, &mut output)
                }
                _ => push.receive_over_stdio(destination, attempt, &mut input, &mut output),
            }
            .map_err(AgentError::Push)
        }
    }
}
