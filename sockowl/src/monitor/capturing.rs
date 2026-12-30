//! Packet capture: start, stop, follow a process, drain the ring.

use super::*;

impl<K: Kernel> Monitor<K> {
    /// A process capture follows the process: new flows join, closed ones
    /// leave, and so do flows whose owner no longer runs the exe (a reused
    /// pid).
    pub(crate) fn sync_process_capture(&mut self) -> anyhow::Result<()> {
        let Some(Capturing { info: CaptureInfo { target: Target::Process { pid, exe, .. }, running: true, .. }, .. }) =
            &self.capture
        else {
            return Ok(());
        };
        let keys = self.process_flows(*pid, exe);
        self.probe.capture_flows(&keys)
    }

    /// The flows of process `pid` whose owner runs exactly `exe`
    /// (`ProcDetails::path`). A flow whose path is not known is left out.
    pub(crate) fn process_flows(&self, pid: u32, exe: &str) -> HashSet<sockowl_common::FlowKey> {
        self.collector
            .flows
            .values()
            .filter(|f| {
                f.owner
                    .as_ref()
                    .is_some_and(|o| o.pid == pid && o.details.as_ref().and_then(|d| d.path.as_deref()) == Some(exe))
            })
            .map(|f| f.key)
            .collect()
    }

    /// Starts a capture. `replace` must be the id of the running capture
    /// (None: none may run), else nothing changes: a UI never ends a
    /// capture it did not show. A process target must name the exact exe
    /// that the pid runs now. The old capture ends first. If the new one
    /// fails, none runs: a process capture must not come back at the next
    /// tick.
    pub(crate) fn start_capture(&mut self, target: Target, replace: Option<u64>) -> anyhow::Result<()> {
        let running = self.capture.as_ref().filter(|c| c.info.running).map(|c| c.info.id);
        if running.is_some() && running != replace {
            anyhow::bail!("another capture runs now: nothing changed, stop it first or try again");
        }
        if let Target::Process { pid, exe, .. } = &target {
            // Every flow of the pid with a known path must run `exe`, and
            // at least one does: else the pid was reused, or never ran it.
            let paths: HashSet<Option<&str>> = self
                .collector
                .flows
                .values()
                .filter_map(|f| f.owner.as_ref().filter(|o| o.pid == *pid))
                .filter_map(|o| o.details.as_ref().map(|d| d.path.as_deref()))
                .collect();
            if paths.is_empty() || paths.iter().any(|p| *p != Some(exe.as_str())) {
                anyhow::bail!("process {pid} does not run this program now: nothing changed");
            }
            // The details are of the last tick: a pid reused since then
            // refuses, and the next tick reads it again.
            if self.procs.is_stale(*pid, self.start_of) {
                anyhow::bail!("process {pid} changed since the last update: nothing changed, try again");
            }
        }
        if let Some(cap) = self.capture.as_mut() {
            cap.info.running = false;
        }
        self.probe.capture_off()?;
        // Packets still queued belong to the old capture.
        self.probe.discard_packets();
        self.packets.clear();
        let started = match &target {
            Target::Interface { index, .. } => self.probe.capture_iface(*index),
            Target::Process { pid, exe, .. } => self.probe.capture_flows(&self.process_flows(*pid, exe)),
            Target::Connection { key, .. } => self.probe.capture_flows(&HashSet::from([*key])),
        };
        if let Err(e) = started {
            let _ = self.probe.capture_off();
            return Err(e);
        }
        self.capture = Some(Capturing {
            info: CaptureInfo { id: self.capture.as_ref().map_or(1, |c| c.info.id + 1), target, running: true, dropped: 0 },
            mono_to_wall: capture::mono_to_wall_offset(),
            drop_base: self.probe.capture_drops(),
        });
        Ok(())
    }

    /// Stops the capture `id`. Packets already captured still go to the
    /// UI. Another capture, which the UI did not show, keeps running.
    pub(crate) fn stop_capture(&mut self, id: u64) -> Result<String, String> {
        match self.capture.as_ref().filter(|c| c.info.running) {
            None => return Err("no capture running".into()),
            Some(c) if c.info.id != id => return Err(format!("capture {id} is not the one running: nothing stopped")),
            Some(_) => {}
        }
        // A failed stop changes nothing: the capture still runs, and the
        // answer is a refusal.
        self.probe.capture_off().map_err(|e| format!("stop failed: {e:#}"))?;
        // Keep what the kernel already captured. The ring holds at most
        // CAPTURE_RING_BYTES, so this ends.
        self.drain_capture(usize::MAX);
        if let Some(cap) = self.capture.as_mut() {
            cap.info.running = false;
        }
        Ok(String::new())
    }

    /// Moves up to `max` packets from the ring to the UI queue and updates
    /// the drop count.
    pub(crate) fn drain_capture(&mut self, max: usize) {
        let Some(cap) = self.capture.as_mut().filter(|c| c.info.running) else { return };
        let offset = cap.mono_to_wall;
        let queue = &mut self.packets;
        self.probe.drain_packets(max, |ev| queue.push(capture::raw_packet(ev, offset)));
        // No UI took them: keep the newest.
        if queue.len() > MAX_QUEUED_PACKETS {
            queue.drain(..queue.len() - MAX_QUEUED_PACKETS);
        }
        cap.info.dropped = self.probe.capture_drops().saturating_sub(cap.drop_base);
    }

    /// Takes the packets captured since the last call.
    pub(crate) fn take_packets(&mut self) -> Vec<RawPacket> {
        std::mem::take(&mut self.packets)
    }
}
