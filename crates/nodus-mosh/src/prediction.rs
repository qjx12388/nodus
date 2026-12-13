use nodus_core::MoshPredictMode;
use std::collections::VecDeque;

/// Speculative local echo state machine (Mosh predictive echo).
#[derive(Debug)]
pub struct PredictionEngine {
    pub mode: MoshPredictMode,
    pending: VecDeque<(u64, Vec<u8>)>,
    last_rtt_ms: u32,
}

impl PredictionEngine {
    pub fn new(mode: MoshPredictMode) -> Self {
        Self {
            mode,
            pending: VecDeque::new(),
            last_rtt_ms: 0,
        }
    }

    pub fn update_rtt(&mut self, rtt_ms: u32) {
        self.last_rtt_ms = rtt_ms;
    }

    pub fn should_predict(&self) -> bool {
        match self.mode {
            MoshPredictMode::Never => false,
            MoshPredictMode::Always => true,
            MoshPredictMode::Adaptive => self.last_rtt_ms >= 40,
        }
    }

    /// Record local keystrokes and return tentative printable echo bytes (underlined) if prediction is active.
    pub fn on_local_input(&mut self, state_num: u64, bytes: &[u8]) -> Option<Vec<u8>> {
        if !self.should_predict() {
            return None;
        }
        let printable: Vec<u8> = bytes
            .iter()
            .copied()
            .filter(|b| (0x20..=0x7e).contains(b))
            .collect();
        if printable.is_empty() {
            return None;
        }
        self.pending.push_back((state_num, printable.clone()));
        // Render tentative characters with underline attribute (`ESC[4m ... ESC[24m`)
        let mut out = Vec::with_capacity(printable.len() + 9);
        out.extend_from_slice(b"\x1b[4m");
        out.extend_from_slice(&printable);
        out.extend_from_slice(b"\x1b[24m");
        Some(out)
    }

    pub fn on_server_ack(&mut self, ack_num: u64) -> usize {
        let mut cleared = 0usize;
        while let Some((n, _)) = self.pending.front() {
            if *n <= ack_num {
                self.pending.pop_front();
                cleared += 1;
            } else {
                break;
            }
        }
        cleared
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}
