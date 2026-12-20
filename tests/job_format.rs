use lucifer_xfer::job_format::{read_id, record};
use std::io::ErrorKind;

#[test]
fn version_one_record_leaves_the_plan_unread() {
    let id = *b"0123456789abcdef";
    let request = b"a\0b";
    let mut bytes = b"XFERJOB\x010123456789abcdef\0\0\0\0\0\0\0\x03a\0b".to_vec();
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    assert_eq!(record(id, request), bytes);

    bytes.extend_from_slice(b"plan");
    let mut input = bytes.as_slice();
    assert_eq!(read_id(&mut input, request).unwrap(), id);
    assert_eq!(input, b"plan");
}

#[test]
fn job_id_requires_the_exact_request_and_an_intact_digest() {
    let mut bytes = record([7; 16], b"push");
    assert_eq!(
        read_id(&mut bytes.as_slice(), b"pull").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        read_id(&mut bytes.as_slice(), b"push").unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn version_one_start_marker_recovers_the_original_plan() {
    use lucifer_xfer::{
        job_format::{JobState, start_record},
        layout::Layout,
        manifest::{self, Manifest},
        recovery::{
            journal::header,
            reconcile::{Binding, Direction},
        },
    };

    let canonical = manifest::encode(Layout::new(3).unwrap(), &[7; 32], &[[7; 32]]).unwrap();
    let binding = Binding {
        job: 42,
        initiator: b"alice",
        agent: b"server",
        direction: Direction::Push,
        source: b"source",
        parent: b"private",
        final_name: "result",
        manifest_id: Manifest::parse(&canonical, None).unwrap().id(),
        expected: Some([7; 32]),
        no_replace: true,
    };
    let plan = header::encode(&binding, &canonical).unwrap();
    let marker = blake3::derive_key("lucifer xfer pending job start v1", &plan);
    assert_eq!(start_record(&plan), marker);
    let bytes = [plan.as_slice(), &marker].concat();
    use lucifer_xfer::job_format::Retry;
    let started = JobState::read(&mut bytes.as_slice(), binding.job).unwrap();
    assert!(matches!(&started, JobState::Started(saved) if *saved == plan));

    let requested = JobState::read(&mut [].as_slice(), binding.job).unwrap();
    for expected in [None, Some([7; 32]), Some([8; 32])] {
        assert_eq!(requested.retry(expected).unwrap(), Retry::Transfer);
    }
    let planned = JobState::read(&mut plan.as_slice(), binding.job).unwrap();
    for (state, retry) in [(&planned, Retry::Transfer), (&started, Retry::Query)] {
        assert_eq!(state.retry(Some([7; 32])).unwrap(), retry);
        for expected in [None, Some([8; 32])] {
            let error = state.retry(expected).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        }
    }

    let unhashed = header::encode(
        &Binding {
            expected: None,
            ..binding
        },
        &canonical,
    )
    .unwrap();
    let marker = start_record(&unhashed);
    for (saved, retry) in [
        (unhashed.clone(), Retry::Transfer),
        ([unhashed.as_slice(), &marker].concat(), Retry::Query),
    ] {
        let state = JobState::read(&mut saved.as_slice(), binding.job).unwrap();
        assert_eq!(state.retry(None).unwrap(), retry);
        let error = state.retry(Some([7; 32])).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
    }

    let mut corrupt = plan.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for state in [
        JobState::Planned(corrupt.clone()),
        JobState::Started(corrupt),
    ] {
        let error = state.retry(Some([7; 32])).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
}

#[test]
fn push_request_preserves_non_utf8_path_bytes() {
    use lucifer_xfer::{job_format::copy_request, recovery::reconcile::Direction};
    assert_eq!(
        copy_request(Direction::Push, b"/\xff", "host", "x"),
        b"LRQ1\x01\0\0\0\0\0\0\0\x02/\xff\0\0\0\0\0\0\0\x04host\0\0\0\0\0\0\0\x01x"
    );
}
