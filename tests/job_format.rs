use lucifer_xfer::{
    job_format::{JobState, read_id, record, start_record},
    layout::Layout,
    manifest::{self, Manifest},
    recovery::{
        journal::header,
        reconcile::{Binding, Direction},
    },
};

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
fn truncated_job_records_and_forged_lengths_cannot_supply_an_id() {
    let request = b"push";
    let bytes = record([7; 16], request);
    for cut in 0..bytes.len() {
        assert!(read_id(&mut &bytes[..cut], request).is_err(), "cut {cut}");
    }

    let reject = |mut wrong: Vec<u8>| {
        wrong.extend_from_slice(b"plan");
        let mut input = wrong.as_slice();
        assert_eq!(
            read_id(&mut input, request).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(input, b"plan");
    };
    // Check each field with both the original and a recomputed record digest.
    for (version, length) in [(2, 4_u64), (1, 0), (1, 3), (1, 5), (1, u64::MAX)] {
        let mut wrong = bytes.clone();
        wrong[7] = version;
        wrong[24..32].copy_from_slice(&length.to_be_bytes());
        reject(wrong.clone());
        let (body, digest) = wrong.split_at_mut(bytes.len() - blake3::OUT_LEN);
        digest.copy_from_slice(blake3::hash(body).as_bytes());
        reject(wrong);
    }
}

fn pending_plan() -> (Binding<'static>, Vec<u8>) {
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
    (binding, canonical)
}

#[test]
fn invalid_plans_never_reach_persistence() {
    let (binding, canonical) = pending_plan();
    let plan = header::encode(&binding, &canonical).unwrap();
    for candidate in [
        Binding {
            job: binding.job + 1,
            ..binding
        },
        Binding {
            no_replace: false,
            ..binding
        },
    ] {
        for mut state in [
            JobState::Requested,
            JobState::Planned(plan.clone()),
            JobState::Started(plan.clone()),
        ] {
            let before = std::mem::discriminant(&state);
            let error = state
                .save_plan(binding.job, &candidate, &canonical, |_| {
                    panic!("invalid plan reached persistence")
                })
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert_eq!(std::mem::discriminant(&state), before);
            if let JobState::Planned(saved) | JobState::Started(saved) = state {
                assert_eq!(saved, plan);
            }
        }
    }
}

#[test]
fn plan_and_start_are_appended_once_across_rechecks() {
    let (binding, canonical) = pending_plan();
    let plan = header::encode(&binding, &canonical).unwrap();
    let mut state = JobState::Requested;
    assert_eq!(
        state
            .record_start(|_| panic!("unexpected start marker"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    let mut bytes = Vec::new();
    state
        .save_plan(binding.job, &binding, &canonical, |data| {
            bytes.extend_from_slice(data.unwrap());
            Ok(())
        })
        .unwrap();
    assert_eq!(bytes, plan);

    let changed = Binding {
        final_name: "other",
        ..binding
    };
    for started in [false, true] {
        if started {
            state
                .record_start(|marker| {
                    bytes.extend_from_slice(marker);
                    Ok(())
                })
                .unwrap();
        }
        for candidate in [binding, changed] {
            let mut checked = false;
            let result = state.save_plan(binding.job, &candidate, &canonical, |data| {
                assert!(data.is_none());
                checked = true;
                Ok(())
            });
            assert!(checked);
            if candidate == binding {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::AlreadyExists);
            }
            if started {
                assert!(matches!(&state, JobState::Started(saved) if saved == &plan));
            } else {
                assert!(matches!(&state, JobState::Planned(saved) if saved == &plan));
            }
        }
    }
    assert_eq!(
        state
            .record_start(|_| panic!("duplicate start marker"))
            .unwrap_err()
            .kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(bytes, [plan.as_slice(), &start_record(&plan)].concat());
}

#[test]
fn failed_persistence_does_not_advance_the_job() {
    let (binding, canonical) = pending_plan();
    let mut state = JobState::Requested;
    let error = state
        .save_plan(binding.job, &binding, &canonical, |_| {
            Err(ErrorKind::StorageFull.into())
        })
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert!(matches!(state, JobState::Requested));

    let plan = header::encode(&binding, &canonical).unwrap();
    let mut recovered = JobState::read(&mut plan.as_slice(), binding.job).unwrap();
    let mut changed = binding;
    changed.agent = b"other";
    let error = recovered
        .save_plan(changed.job, &changed, &canonical, |_| {
            Err(ErrorKind::PermissionDenied.into())
        })
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);

    let error = recovered
        .record_start(|_| Err(ErrorKind::StorageFull.into()))
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageFull);
    assert!(matches!(recovered, JobState::Planned(saved) if saved == plan));
}

#[test]
fn job_recovery_rejects_incomplete_foreign_or_extra_start_bytes() {
    let (binding, canonical) = pending_plan();
    let plan = header::encode(&binding, &canonical).unwrap();
    let marker = start_record(&plan);
    let reject = |job, tail: &[u8]| {
        let bytes = [plan.as_slice(), tail].concat();
        assert!(matches!(
            JobState::read(&mut bytes.as_slice(), job),
            Err(error) if error.kind() == ErrorKind::InvalidData
        ));
    };
    for cut in 1..marker.len() {
        reject(binding.job, &marker[..cut]);
    }
    let mut extended = marker.to_vec();
    extended.push(0);
    reject(binding.job, &extended);

    let other = Binding {
        final_name: "other",
        ..binding
    };
    let other_plan = header::encode(&other, &canonical).unwrap();
    reject(binding.job, &start_record(&other_plan));
    reject(binding.job + 1, &[]);
    reject(binding.job + 1, &marker);
}

#[test]
fn version_one_start_marker_recovers_the_original_plan() {
    let (binding, canonical) = pending_plan();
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
fn copy_request_keeps_direction_and_field_boundaries_in_the_job_index() {
    use lucifer_xfer::job_format::copy_request;

    let request = copy_request(Direction::Pull, b"/a", "host", "b猫");
    let id = [7; 16];
    let index = record(id, &request);
    assert_eq!(read_id(&mut index.as_slice(), &request).unwrap(), id);
    // Without length prefixes, the fields always concatenate to the same bytes.
    for other in [
        copy_request(Direction::Push, b"/a", "host", "b猫"),
        copy_request(Direction::Pull, b"/ah", "ost", "b猫"),
        copy_request(Direction::Pull, b"/a", "hostb", "猫"),
    ] {
        assert_eq!(other.len(), request.len());
        assert_eq!(
            read_id(&mut index.as_slice(), &other).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }
}

#[test]
fn copy_request_counts_utf8_bytes_beyond_one_byte_lengths() {
    use lucifer_xfer::job_format::copy_request;

    let remote = "猫".repeat(86);
    let request = copy_request(Direction::Pull, b"/a", "h", &remote);
    let mut expected = b"LRQ1\x02\0\0\0\0\0\0\0\x02/a\0\0\0\0\0\0\0\x01h".to_vec();
    expected.extend_from_slice(&258_u64.to_be_bytes());
    expected.extend_from_slice(remote.as_bytes());
    assert_eq!(request, expected);
}

#[test]
fn push_request_preserves_non_utf8_path_bytes() {
    use lucifer_xfer::job_format::copy_request;
    assert_eq!(
        copy_request(Direction::Push, b"/\xff", "host", "x"),
        b"LRQ1\x01\0\0\0\0\0\0\0\x02/\xff\0\0\0\0\0\0\0\x04host\0\0\0\0\0\0\0\x01x"
    );
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn saved_push_sends_manifest_only_for_the_indexed_parent() {
    use lucifer_xfer::{
        push_binding::query_saved_push,
        recovery::checkpoint::{batch::Attempt, confirmation::QueryResult},
    };

    let (mut binding, canonical) = pending_plan();
    binding.source = &[4; 32];
    binding.parent = &[5; 16];
    let saved = header::encode(&binding, &canonical).unwrap();
    let plan = header::decode(&saved).unwrap();
    let attempt = Attempt { job: 42, nonce: 9 };
    for parent in [[6; 16], [5; 16]] {
        let mut reply = Vec::new();
        for (number, tag, value) in [(1u64, b"PRNT", &parent[..]), (3, b"DONE", &[7; 32][..])] {
            reply.extend((44 + value.len() as u32).to_be_bytes());
            reply.extend(attempt.job.to_be_bytes());
            reply.extend(attempt.nonce.to_be_bytes());
            reply.extend(number.to_be_bytes());
            reply.extend(tag);
            reply.extend(value);
        }
        let mut input = reply.as_slice();
        let mut output = Vec::new();
        let result = query_saved_push(attempt, &plan, &mut input, &mut output);
        assert_eq!(&output[44..48], b"SRCE");
        assert_eq!(&output[48..80], binding.source);
        if parent != binding.parent {
            assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
            assert_eq!(output.len(), 112);
            assert_eq!(input.len(), 80);
        } else {
            assert_eq!(result.unwrap(), QueryResult::Receipt);
            assert_eq!(
                manifest::wire::read(&mut &output[112..], attempt, 2, None).unwrap(),
                canonical
            );
            assert!(input.is_empty());
        }
    }
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn saved_push_rejects_incompatible_plans_before_exchange() {
    use lucifer_xfer::{push_binding::query_saved_push, recovery::checkpoint::batch::Attempt};

    let (mut binding, canonical) = pending_plan();
    binding.source = &[4; 32];
    binding.parent = &[5; 16];
    let attempt = Attempt {
        job: binding.job,
        nonce: 9,
    };
    for invalid in [
        Binding {
            job: binding.job + 1,
            ..binding
        },
        Binding {
            direction: Direction::Pull,
            ..binding
        },
        Binding {
            source: &[4; 31],
            ..binding
        },
        Binding {
            source: &[4; 33],
            ..binding
        },
    ] {
        let saved = header::encode(&invalid, &canonical).unwrap();
        let plan = header::decode(&saved).unwrap();
        let mut input = b"unread".as_slice();
        let mut output = Vec::new();
        let error = query_saved_push(attempt, &plan, &mut input, &mut output).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(output.is_empty());
        assert_eq!(input, b"unread");
    }
}
