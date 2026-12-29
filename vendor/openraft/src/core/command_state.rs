#[derive(Debug, Clone)]
#[derive(Default)]
pub(crate) struct CommandState {
    /// The sequence number of the last finished sm command.
    pub(crate) finished_sm_seq: u64,
}

impl CommandState {
    /// Apply and InstallSnapshot share one strictly ordered worker.
    pub(crate) fn finish_ordered(&mut self, seq: u64) {
        debug_assert!(
            self.finished_sm_seq < seq,
            "sm::StateMachine command result is out of order: expect {} < {}",
            self.finished_sm_seq,
            seq
        );
        self.finished_sm_seq = seq;
    }
}
