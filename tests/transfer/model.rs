//! Independent oracle for docs/transfer-state-model.md.
use std::collections::BTreeSet;

pub const SLICE: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Checkpoint(u32),
    LoseWrite(u32),
    Disconnect,
    Damage(u32),
    Resume,
    Commit,
    Race,
    FailReadback(u32),
}

#[derive(Debug, PartialEq)]
pub enum State {
    Receiving,
    Stopped,
    Conflict,
    Published,
}

pub struct Model {
    pub state: State,
    pub generation: u64,
    pub recorded: BTreeSet<u32>,
    damaged: BTreeSet<u32>,
    count: u32,
}

impl Model {
    pub fn start(size: usize, occupied: bool) -> Self {
        Self {
            state: if occupied {
                State::Conflict
            } else {
                State::Receiving
            },
            generation: 0,
            recorded: BTreeSet::new(),
            damaged: BTreeSet::new(),
            count: size.div_ceil(SLICE) as u32,
        }
    }

    pub fn missing(&self) -> Vec<u32> {
        (0..self.count)
            .filter(|i| !self.recorded.contains(i))
            .collect()
    }

    pub fn step(&mut self, op: Op) {
        use Op::*;
        use State::*;
        match (&self.state, op) {
            (Receiving, Checkpoint(i)) if self.missing().contains(&i) => {
                self.recorded.insert(i);
                self.generation += 1;
            }
            (Receiving, LoseWrite(i)) if self.missing().contains(&i) => self.state = Stopped,
            (Receiving, Disconnect) => self.state = Stopped,
            (Stopped, Damage(i)) if self.recorded.contains(&i) => {
                self.damaged.insert(i);
            }
            (Stopped, Resume) => {
                self.recorded.retain(|i| !self.damaged.contains(i));
                self.damaged.clear();
                self.generation += 1;
                self.state = Receiving;
            }
            (Receiving, Race) if self.missing().is_empty() => self.state = Conflict,
            (Receiving, FailReadback(i)) if self.missing().is_empty() && i < self.count => {
                self.damaged.insert(i);
                self.state = Stopped;
            }
            (Receiving, Commit) if self.missing().is_empty() => self.state = Published,
            _ => panic!("illegal model transition {:?} {op:?}", self.state),
        }
    }
}
