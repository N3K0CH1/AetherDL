// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Single-source-of-truth Chromium CDP target & flat-session state machine.
//!
//! Replaces 10 overlapping target tracking fields (`primary_target_id`, `primary_session_id`,
//! `creating_primary_target`, `primary_binding_target`, `allowed_page_targets`,
//! `allowed_target_sessions`, `sub_target_eval_failures`, `visited_primary_targets`,
//! `configured_targets`, `grace_popup_targets`) with one [`TargetRegistry`] where each CDP
//! target occupies **at most one** [`TargetRole`] and **at most one** [`TargetAttachState`].
//! This makes primary-tab grace-reaping, stale-session leaks, and duplicate flat-session
//! attachments structurally unrepresentable.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Mutually exclusive lifecycle role of a tracked Chromium page target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TargetRole {
    /// Active primary capture tab (never reaped by grace-popup timers or HTML guards).
    Primary,
    /// Previous primary tab demoted when another tab became `Primary`.
    /// Permitted to remain open and serve as fallback `Primary` if the active primary closes,
    /// but excluded from `allowed_step_sessions()` so Flow Assistant never ping-pongs back.
    DemotedPrimary,
    /// Explicitly promoted same-host / OAuth / CAPTCHA Step-2 tab polled by Flow Assistant.
    AllowedStep { eval_failures: u32 },
    /// Third-party link-shortener intermediate tab in `unwrap_mode` (configured with guards,
    /// excluded from `is_allowed_page` and Flow Assistant polling).
    UnwrapIntermediate,
    /// Newly opened blank or third-party redirect/CDN popup awaiting download or HTML/timeout reaping.
    GracePopup { expires_at: Instant },
}

/// Action returned by [`TargetRegistry::begin_non_primary_bind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NonPrimaryBindAction {
    /// Target is absent, primary, or already attaching — skip.
    Skip,
    /// Target already holds an attached session — configure/hide without re-attaching.
    AlreadyAttached(String),
    /// Transitioned `Detached -> Attaching(bind_token)` — caller must call `Target.attachToTarget` under guard.
    AttachNow(u64),
}

/// Mutually exclusive flat CDP session attachment state for a tracked target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TargetAttachState {
    Detached,
    Attaching(u64),
    Attached(String),
}

impl TargetAttachState {
    pub(super) fn session_id(&self) -> Option<&str> {
        match self {
            Self::Attached(sid) if !sid.is_empty() => Some(sid.as_str()),
            _ => None,
        }
    }
}

/// Single cohesive slot owning every invariant for one CDP page target.
#[derive(Debug, Clone)]
pub(super) struct TargetSlot {
    pub(super) role: TargetRole,
    pub(super) attach: TargetAttachState,
    pub(super) configured: bool,
}

/// Outcome returned by [`TargetRegistry::remove_target`] on `Target.targetDestroyed`.
#[derive(Debug, Default)]
pub(super) struct RemovedTargetOutcome {
    pub(super) was_primary: bool,
    pub(super) promoted_new_primary: bool,
    pub(super) evicted_sids: Vec<String>,
}

/// Authoritative per-session registry of all Chromium page targets.
///
/// Invariants maintained by every mutation:
/// 1. `primary_id == Some(id)` iff `slots.get(id)` has `role == TargetRole::Primary`, and no
///    other slot has `TargetRole::Primary`.
/// 2. A `Primary` or `AllowedStep` slot can never simultaneously be a `GracePopup`.
/// 3. Each slot holds at most one flat CDP session (`TargetAttachState`).
#[derive(Debug, Default)]
pub(super) struct TargetRegistry {
    slots: HashMap<String, TargetSlot>,
    primary_id: Option<String>,
    visited_primaries: HashSet<String>,
    creating_primary: bool,
    next_bind_token: u64,
}

impl TargetRegistry {
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn alloc_bind_token(&mut self) -> u64 {
        self.next_bind_token = self.next_bind_token.wrapping_add(1);
        if self.next_bind_token == 0 {
            self.next_bind_token = 1;
        }
        self.next_bind_token
    }

    // ── Queries ─────────────────────────────────────────────────────────────

    pub(super) fn primary_id(&self) -> &str {
        self.primary_id.as_deref().unwrap_or("")
    }

    pub(super) fn primary_session(&self) -> &str {
        self.primary_id
            .as_deref()
            .and_then(|tid| self.slots.get(tid))
            .and_then(|slot| slot.attach.session_id())
            .unwrap_or("")
    }

    pub(super) fn is_primary(&self, tid: &str) -> bool {
        !tid.is_empty() && self.primary_id.as_deref() == Some(tid)
    }

    pub(super) fn is_creating_primary(&self) -> bool {
        self.creating_primary
    }

    pub(super) fn set_creating_primary(&mut self, creating: bool) {
        self.creating_primary = creating;
    }

    pub(super) fn is_attaching_primary(&self, tid: &str) -> bool {
        self.is_primary(tid)
            && self
                .slots
                .get(tid)
                .is_some_and(|s| matches!(s.attach, TargetAttachState::Attaching(_)))
    }

    /// True when `tid` is `Primary`, `DemotedPrimary`, or an explicitly promoted `AllowedStep`.
    pub(super) fn is_allowed_page(&self, tid: &str) -> bool {
        !tid.is_empty()
            && self.slots.get(tid).is_some_and(|s| {
                matches!(
                    s.role,
                    TargetRole::Primary
                        | TargetRole::DemotedPrimary
                        | TargetRole::AllowedStep { .. }
                )
            })
    }

    pub(super) fn is_demoted_primary(&self, tid: &str) -> bool {
        !tid.is_empty()
            && self
                .slots
                .get(tid)
                .is_some_and(|s| matches!(s.role, TargetRole::DemotedPrimary))
    }

    pub(super) fn is_allowed_step(&self, tid: &str) -> bool {
        !tid.is_empty()
            && self
                .slots
                .get(tid)
                .is_some_and(|s| matches!(s.role, TargetRole::AllowedStep { .. }))
    }

    pub(super) fn is_allowed_step_detached(&self, tid: &str) -> bool {
        !tid.is_empty()
            && self.slots.get(tid).is_some_and(|s| {
                matches!(s.role, TargetRole::AllowedStep { .. })
                    && matches!(s.attach, TargetAttachState::Detached)
            })
    }

    pub(super) fn is_grace_popup(&self, tid: &str) -> bool {
        !tid.is_empty()
            && self
                .slots
                .get(tid)
                .is_some_and(|s| matches!(s.role, TargetRole::GracePopup { .. }))
    }

    pub(super) fn is_grace_popup_expired(&self, tid: &str, now: Instant) -> bool {
        !tid.is_empty()
            && self.slots.get(tid).is_some_and(
                |s| matches!(s.role, TargetRole::GracePopup { expires_at } if now >= expires_at),
            )
    }

    #[cfg(test)]
    pub(super) fn is_configured(&self, tid: &str) -> bool {
        !tid.is_empty() && self.slots.get(tid).is_some_and(|s| s.configured)
    }

    pub(super) fn is_subframe(&self, frame_id: &str) -> bool {
        !frame_id.is_empty() && self.primary_id.is_some() && !self.is_allowed_page(frame_id)
    }

    pub(super) fn allowed_step_session(&self, tid: &str) -> Option<&str> {
        let slot = self.slots.get(tid)?;
        if matches!(slot.role, TargetRole::AllowedStep { .. }) {
            slot.attach.session_id()
        } else {
            None
        }
    }

    pub(super) fn allowed_step_sessions(&self) -> Vec<(String, String)> {
        self.slots
            .iter()
            .filter_map(|(tid, slot)| {
                if matches!(slot.role, TargetRole::AllowedStep { .. }) {
                    slot.attach
                        .session_id()
                        .map(|sid| (tid.clone(), sid.to_string()))
                } else {
                    None
                }
            })
            .collect()
    }

    pub(super) fn other_attached_step_targets(&self, exclude_tid: &str) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|(tid, slot)| {
                if !tid.is_empty()
                    && tid != exclude_tid
                    && matches!(
                        slot.role,
                        TargetRole::AllowedStep { .. } | TargetRole::DemotedPrimary
                    )
                    && slot.attach.session_id().is_some()
                {
                    Some(tid.clone())
                } else {
                    None
                }
            })
            .collect()
    }

    pub(super) fn visited_primaries(&self) -> &HashSet<String> {
        &self.visited_primaries
    }

    #[cfg(test)]
    pub(super) fn has_visited_primary(&self, tid: &str) -> bool {
        self.visited_primaries.contains(tid)
    }

    #[cfg(test)]
    pub(super) fn mark_visited_primary(&mut self, tid: &str) {
        self.visited_primaries.insert(tid.to_string());
    }

    #[cfg(test)]
    pub(super) fn eval_failures(&self, tid: &str) -> u32 {
        match self.slots.get(tid).map(|s| &s.role) {
            Some(TargetRole::AllowedStep { eval_failures }) => *eval_failures,
            _ => 0,
        }
    }

    // ── Primary Lifecycle Transitions ───────────────────────────────────────

    fn demote_existing_primary_if_different(&mut self, next_primary: &str) {
        if let Some(prev) = self.primary_id.take() {
            if prev == next_primary {
                self.primary_id = Some(prev);
                return;
            }
            if let Some(slot) = self.slots.get_mut(&prev)
                && matches!(slot.role, TargetRole::Primary)
            {
                slot.role = TargetRole::DemotedPrimary;
                if matches!(slot.attach, TargetAttachState::Attaching(_)) {
                    slot.attach = TargetAttachState::Detached;
                }
            }
        }
    }

    /// Pre-claim `tid` as `Primary` in `Attaching(token)` state BEFORE awaiting `Target.attachToTarget`.
    /// Returns `None` if a bind for `tid` is already in flight or `tid` is already attached as primary.
    /// Otherwise returns `Some((bind_token, replaced_session_id))` so the caller can evict any
    /// prior flat session that was attached under a non-primary role.
    pub(super) fn begin_primary_bind(&mut self, tid: &str) -> Option<(u64, Option<String>)> {
        if tid.is_empty() {
            return None;
        }
        if self.is_primary(tid)
            && self.slots.get(tid).is_some_and(|s| {
                matches!(
                    s.attach,
                    TargetAttachState::Attaching(_) | TargetAttachState::Attached(_)
                )
            })
        {
            return None;
        }
        self.demote_existing_primary_if_different(tid);
        let prev_sid = self
            .slots
            .get(tid)
            .and_then(|s| s.attach.session_id().map(str::to_string));
        let configured = if prev_sid.is_some() {
            false
        } else {
            self.slots.get(tid).is_some_and(|s| s.configured)
        };
        let token = self.alloc_bind_token();
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::Primary,
                attach: TargetAttachState::Attaching(token),
                configured,
            },
        );
        self.primary_id = Some(tid.to_string());
        Some((token, prev_sid))
    }

    /// Complete an in-flight primary bind with flat session `sid`.
    /// Only accepts if `tid` is still `Primary` and either still `Attaching(bind_token)`
    /// or already `Attached(sid)` — never resurrects a detached target or overwrites a newer bind.
    /// Returns `(accepted, replaced_session_id)`.
    pub(super) fn finish_primary_bind(
        &mut self,
        tid: &str,
        sid: String,
        bind_token: u64,
    ) -> (bool, Option<String>) {
        if tid.is_empty() || sid.is_empty() || !self.is_primary(tid) {
            return (false, None);
        }
        let Some(slot) = self.slots.get(tid) else {
            return (false, None);
        };
        let owns_slot = slot.attach == TargetAttachState::Attaching(bind_token)
            || slot.attach.session_id() == Some(sid.as_str());
        if !owns_slot {
            return (false, None);
        }
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::Primary,
                attach: TargetAttachState::Attached(sid),
                configured: true,
            },
        );
        self.visited_primaries.insert(tid.to_string());
        (true, None)
    }

    /// Roll back a failed `Target.attachToTarget(tid)` on primary bind, strictly scoped to `bind_token`.
    pub(super) fn fail_primary_bind(&mut self, tid: &str, bind_token: u64) {
        if self.is_primary(tid) {
            let owns_bind = self
                .slots
                .get(tid)
                .is_some_and(|s| s.attach == TargetAttachState::Attaching(bind_token));
            if owns_bind {
                self.primary_id = None;
                self.slots.remove(tid);
            }
        } else if self.is_grace_popup(tid)
            && self
                .slots
                .get(tid)
                .is_some_and(|s| s.attach == TargetAttachState::Attaching(bind_token))
        {
            self.slots.remove(tid);
        }
    }

    /// Clear `Attaching(bind_token)` -> `Detached` if a bind task is dropped/cancelled mid-await,
    /// regardless of whether the target changed role (e.g. promoted to `Primary`) while awaiting.
    pub(super) fn finish_attaching_guard(&mut self, tid: &str, bind_token: u64) {
        if let Some(slot) = self.slots.get_mut(tid)
            && slot.attach == TargetAttachState::Attaching(bind_token)
        {
            slot.attach = TargetAttachState::Detached;
        }
    }

    /// Auto-adopt `tid` as `Primary` (`Detached`) when no primary exists and creation is idle.
    pub(super) fn adopt_primary_if_empty(&mut self, tid: &str) -> bool {
        if tid.is_empty() || self.creating_primary || self.primary_id.is_some() {
            return false;
        }
        let configured = self.slots.get(tid).is_some_and(|s| s.configured);
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::Primary,
                attach: TargetAttachState::Detached,
                configured,
            },
        );
        self.primary_id = Some(tid.to_string());
        true
    }

    /// Directly set `tid` as primary (used for deterministic test setup or explicit primary adoption).
    #[cfg(test)]
    pub(super) fn set_primary(&mut self, tid: &str, sid: Option<&str>) {
        if tid.is_empty() {
            self.primary_id = None;
            return;
        }
        self.demote_existing_primary_if_different(tid);
        let attach = match sid {
            Some(s) if !s.is_empty() => TargetAttachState::Attached(s.to_string()),
            _ => TargetAttachState::Detached,
        };
        let configured = self.slots.get(tid).is_some_and(|s| s.configured);
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::Primary,
                attach,
                configured,
            },
        );
        self.primary_id = Some(tid.to_string());
    }

    /// Record a `Target.attachedToTarget` flat session for the active primary tab.
    /// Returns `(needs_configure, replaced_session_id)`.
    pub(super) fn attach_primary_session(
        &mut self,
        tid: &str,
        sid: &str,
    ) -> (bool, Option<String>) {
        if !self.is_primary(tid) || sid.is_empty() {
            return (false, None);
        }
        if let Some(slot) = self.slots.get_mut(tid) {
            let prev_sid = slot
                .attach
                .session_id()
                .filter(|&p| p != sid)
                .map(str::to_string);
            let changed = slot.attach.session_id() != Some(sid);
            let was_configured = slot.configured;
            slot.role = TargetRole::Primary;
            slot.attach = TargetAttachState::Attached(sid.to_string());
            slot.configured = true;
            self.visited_primaries.insert(tid.to_string());
            return (changed || !was_configured, prev_sid);
        }
        (false, None)
    }

    /// Clear primary flat session on verified terminal eval error so `bind_primary_target` can rebind.
    pub(super) fn clear_primary_session_if_matches(
        &mut self,
        expected_tid: &str,
        expected_sid: &str,
    ) -> bool {
        if !self.is_primary(expected_tid) {
            return false;
        }
        if let Some(slot) = self.slots.get_mut(expected_tid)
            && slot.attach.session_id() == Some(expected_sid)
        {
            slot.attach = TargetAttachState::Detached;
            return true;
        }
        false
    }

    /// Promote a verified `AllowedStep` tab `(sub_tid, sub_sid)` to `Primary` (Flow Assistant).
    pub(super) fn promote_step_to_primary(&mut self, sub_tid: &str, expected_sid: &str) -> bool {
        let Some(slot) = self.slots.get(sub_tid) else {
            return false;
        };
        if !matches!(slot.role, TargetRole::AllowedStep { .. })
            || slot.attach.session_id() != Some(expected_sid)
        {
            return false;
        }
        self.demote_existing_primary_if_different(sub_tid);
        if let Some(slot) = self.slots.get_mut(sub_tid) {
            slot.role = TargetRole::Primary;
            slot.attach = TargetAttachState::Attached(expected_sid.to_string());
        }
        self.primary_id = Some(sub_tid.to_string());
        self.visited_primaries.insert(sub_tid.to_string());
        true
    }

    /// Atomically clear primary and optional `fallback_tid` tracking before `Target.createTarget`.
    /// Returns `(old_tid, evicted_session_ids)`.
    pub(super) fn clear_primary(&mut self, fallback_tid: &str) -> (String, Vec<String>) {
        let cur_tid = self.primary_id.take().unwrap_or_default();
        let mut evict_sids = Vec::new();
        for tid in [cur_tid.as_str(), fallback_tid] {
            if !tid.is_empty() {
                if let Some(slot) = self.slots.remove(tid)
                    && let Some(sid) = slot.attach.session_id()
                {
                    evict_sids.push(sid.to_string());
                }
                self.visited_primaries.remove(tid);
            }
        }
        let old_tid = if !cur_tid.is_empty() {
            cur_tid
        } else {
            fallback_tid.to_string()
        };
        (old_tid, evict_sids)
    }

    // ── Non-Primary Role Transitions ────────────────────────────────────────

    /// Promote a non-primary target to `AllowedStep`, optionally attaching `sid`.
    /// Returns `(was_grace, need_cfg_or_attach, replaced_session_id)`.
    /// No-op returning `(false, false, None)` if `tid` is empty or `Primary`.
    /// Preserves `DemotedPrimary` role while recording `sid` and signalling configuration when
    /// `DemotedPrimary` re-attaches after a prior detach or switches sessions.
    pub(super) fn promote_allowed_step(
        &mut self,
        tid: &str,
        sid: Option<&str>,
    ) -> (bool, bool, Option<String>) {
        if tid.is_empty() || self.is_primary(tid) {
            return (false, false, None);
        }
        if let Some(slot) = self.slots.get_mut(tid)
            && matches!(slot.role, TargetRole::DemotedPrimary)
        {
            if let Some(s) = sid.filter(|s| !s.is_empty()) {
                let prev_sid = slot
                    .attach
                    .session_id()
                    .filter(|&p| p != s)
                    .map(str::to_string);
                let changed = slot.attach.session_id() != Some(s);
                let was_cfg = slot.configured;
                slot.attach = TargetAttachState::Attached(s.to_string());
                slot.configured = true;
                return (false, changed || !was_cfg, prev_sid);
            }
            return (false, false, None);
        }
        let prev = self.slots.get(tid);
        let was_grace = prev.is_some_and(|s| matches!(s.role, TargetRole::GracePopup { .. }));
        let prev_configured = prev.is_some_and(|s| s.configured);
        let prev_attach = prev
            .map(|s| s.attach.clone())
            .unwrap_or(TargetAttachState::Detached);
        let prev_eval_failures = match prev.map(|s| &s.role) {
            Some(TargetRole::AllowedStep { eval_failures }) => *eval_failures,
            _ => 0,
        };

        let (next_attach, reset_failures, replaced_sid) = match sid {
            Some(s) if !s.is_empty() => {
                let changed = prev_attach.session_id() != Some(s);
                let old_sid = prev_attach
                    .session_id()
                    .filter(|&p| p != s)
                    .map(str::to_string);
                (TargetAttachState::Attached(s.to_string()), changed, old_sid)
            }
            _ => (prev_attach.clone(), false, None),
        };
        let eval_failures = if reset_failures {
            0
        } else {
            prev_eval_failures
        };
        let newly_configured = !prev_configured;
        let need_cfg_or_attach = if sid.is_some() {
            newly_configured || was_grace || prev_attach.session_id() != next_attach.session_id()
        } else if matches!(next_attach, TargetAttachState::Attaching(_)) {
            false
        } else {
            newly_configured || was_grace || matches!(next_attach, TargetAttachState::Detached)
        };
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::AllowedStep { eval_failures },
                attach: next_attach,
                configured: true,
            },
        );
        (was_grace, need_cfg_or_attach, replaced_sid)
    }

    /// Atomically claim a non-primary target before awaiting `Target.attachToTarget`.
    pub(super) fn begin_non_primary_bind(&mut self, tid: &str) -> NonPrimaryBindAction {
        if tid.is_empty() || self.is_primary(tid) {
            return NonPrimaryBindAction::Skip;
        }
        let Some(slot) = self.slots.get(tid) else {
            return NonPrimaryBindAction::Skip;
        };
        match &slot.attach {
            TargetAttachState::Attached(sid) if !sid.is_empty() => {
                NonPrimaryBindAction::AlreadyAttached(sid.clone())
            }
            TargetAttachState::Attaching(_) => NonPrimaryBindAction::Skip,
            TargetAttachState::Detached | TargetAttachState::Attached(_) => {
                let token = self.alloc_bind_token();
                if let Some(slot_mut) = self.slots.get_mut(tid) {
                    slot_mut.attach = TargetAttachState::Attaching(token);
                }
                NonPrimaryBindAction::AttachNow(token)
            }
        }
    }

    /// Record an attached flat session on a tracked target (from `bind_allowed_target`).
    /// Only completes if the slot is still `Attaching(bind_token)` or already `Attached(sid)` —
    /// never resurrects a detached target or overwrites a newer session.
    /// Also completes cleanly if `tid` was promoted to `Primary` while this `bind_token` was in flight.
    /// Returns `(accepted, replaced_session_id)`.
    pub(super) fn finish_allowed_attach(
        &mut self,
        tid: &str,
        sid: &str,
        bind_token: u64,
    ) -> (bool, Option<String>) {
        if tid.is_empty() || sid.is_empty() {
            return (false, None);
        }
        let Some(slot) = self.slots.get_mut(tid) else {
            return (false, None);
        };
        let owns_slot = slot.attach == TargetAttachState::Attaching(bind_token)
            || slot.attach.session_id() == Some(sid);
        if !owns_slot {
            return (false, None);
        }
        match slot.role {
            TargetRole::Primary => {
                slot.attach = TargetAttachState::Attached(sid.to_string());
                slot.configured = true;
                self.visited_primaries.insert(tid.to_string());
                (true, None)
            }
            TargetRole::AllowedStep { .. }
            | TargetRole::DemotedPrimary
            | TargetRole::GracePopup { .. }
            | TargetRole::UnwrapIntermediate => {
                slot.attach = TargetAttachState::Attached(sid.to_string());
                slot.configured = true;
                (true, None)
            }
        }
    }

    /// Route a non-primary target strictly into `GracePopup` (never overwriting `Primary`).
    /// Preserves/records flat session `sid` when provided so session maps stay clean on eviction.
    /// Returns `(newly_entered_grace, sid_changed, replaced_session_id)`.
    pub(super) fn mark_grace_popup(
        &mut self,
        tid: &str,
        expires_at: Instant,
        sid: Option<&str>,
    ) -> (bool, bool, Option<String>) {
        if tid.is_empty() || self.is_primary(tid) {
            return (false, false, None);
        }
        if let Some(slot) = self.slots.get_mut(tid)
            && matches!(slot.role, TargetRole::GracePopup { .. })
        {
            if let Some(s) = sid.filter(|s| !s.is_empty()) {
                let prev_sid = slot
                    .attach
                    .session_id()
                    .filter(|&p| p != s)
                    .map(str::to_string);
                let sid_changed = slot.attach.session_id() != Some(s);
                slot.attach = TargetAttachState::Attached(s.to_string());
                if sid_changed {
                    slot.configured = false;
                }
                return (false, sid_changed, prev_sid);
            }
            return (false, false, None);
        }
        let prev = self.slots.get(tid);
        let (attach, sid_changed, prev_sid) = match sid.filter(|s| !s.is_empty()) {
            Some(s) => {
                let old = prev
                    .and_then(|p| p.attach.session_id())
                    .filter(|&p| p != s)
                    .map(str::to_string);
                let changed = prev.and_then(|p| p.attach.session_id()) != Some(s);
                (TargetAttachState::Attached(s.to_string()), changed, old)
            }
            None => (
                prev.map(|s| s.attach.clone())
                    .unwrap_or(TargetAttachState::Detached),
                false,
                None,
            ),
        };
        let configured = if sid_changed {
            false
        } else {
            prev.is_some_and(|s| s.configured)
        };
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::GracePopup { expires_at },
                attach,
                configured,
            },
        );
        (true, sid_changed, prev_sid)
    }

    /// Route a non-primary `unwrap_mode` third-party shortener target into `UnwrapIntermediate`.
    /// Never overwrites `Primary`. Preserves/records flat session `sid` when provided.
    /// Returns `(sid_changed, replaced_session_id)`.
    pub(super) fn mark_unwrap_intermediate(
        &mut self,
        tid: &str,
        sid: Option<&str>,
    ) -> (bool, Option<String>) {
        if tid.is_empty() || self.is_primary(tid) {
            return (false, None);
        }
        let prev = self.slots.get(tid);
        let (attach, sid_changed, prev_sid) = match sid.filter(|s| !s.is_empty()) {
            Some(s) => {
                let old = prev
                    .and_then(|p| p.attach.session_id())
                    .filter(|&p| p != s)
                    .map(str::to_string);
                let changed = prev.and_then(|p| p.attach.session_id()) != Some(s);
                (TargetAttachState::Attached(s.to_string()), changed, old)
            }
            None => (
                prev.map(|s| s.attach.clone())
                    .unwrap_or(TargetAttachState::Detached),
                false,
                None,
            ),
        };
        let configured = if sid_changed {
            false
        } else {
            prev.is_some_and(|s| s.configured)
        };
        self.slots.insert(
            tid.to_string(),
            TargetSlot {
                role: TargetRole::UnwrapIntermediate,
                attach,
                configured,
            },
        );
        (sid_changed, prev_sid)
    }

    /// Mark `tid` as configured; returns `true` on `false -> true` transition.
    pub(super) fn mark_configured(&mut self, tid: &str) -> bool {
        if let Some(slot) = self.slots.get_mut(tid) {
            if slot.configured {
                false
            } else {
                slot.configured = true;
                true
            }
        } else {
            false
        }
    }

    /// Roll back configuration & detach session strictly for an in-flight bind owned by
    /// `bind_token` (even if `tid` was promoted to `Primary` mid-flight). Never touches
    /// slots that already moved on to an `Attached` session or a newer `Attaching` token.
    pub(super) fn clear_configured_and_detach_for_token(
        &mut self,
        tid: &str,
        bind_token: u64,
    ) -> Option<String> {
        let slot = self.slots.get_mut(tid)?;
        if slot.attach == TargetAttachState::Attaching(bind_token) {
            slot.configured = false;
            slot.attach = TargetAttachState::Detached;
            if let TargetRole::AllowedStep {
                ref mut eval_failures,
            } = slot.role
            {
                *eval_failures = 0;
            }
        }
        None
    }

    /// Demote / remove a non-primary target without touching `Primary`.
    pub(super) fn remove_non_primary(&mut self, tid: &str) -> Option<String> {
        if tid.is_empty() || self.is_primary(tid) {
            return None;
        }
        self.slots
            .remove(tid)
            .and_then(|s| s.attach.session_id().map(str::to_string))
    }

    // ── Flow Assistant Eval-Failure Tracking ────────────────────────────────

    pub(super) fn clear_sub_target_eval_failures(&mut self, sub_tid: &str, sub_sid: &str) {
        if let Some(slot) = self.slots.get_mut(sub_tid)
            && slot.attach.session_id() == Some(sub_sid)
            && let TargetRole::AllowedStep {
                ref mut eval_failures,
            } = slot.role
        {
            *eval_failures = 0;
        }
    }

    pub(super) fn record_sub_target_eval_error(
        &mut self,
        sub_tid: &str,
        sub_sid: &str,
        terminal: bool,
        max_failures: u32,
    ) -> bool {
        let Some(slot) = self.slots.get_mut(sub_tid) else {
            return false;
        };
        if slot.attach.session_id() != Some(sub_sid) {
            return false;
        }
        let TargetRole::AllowedStep {
            ref mut eval_failures,
        } = slot.role
        else {
            return false;
        };
        let should_evict = if terminal {
            true
        } else {
            *eval_failures = eval_failures.saturating_add(1);
            *eval_failures >= max_failures
        };
        if should_evict {
            slot.attach = TargetAttachState::Detached;
            slot.configured = false;
            *eval_failures = 0;
        }
        should_evict
    }

    // ── CDP Detach / Destroy / Session Reset ────────────────────────────────

    /// Handle `Target.detachedFromTarget(tid, sid)`, clearing strictly matching session bindings
    /// and returning all evicted flat session IDs for script/isolated-world cleanup.
    /// When `sid` is non-empty, matches strictly by `sid` so a stale detach event never clobbers
    /// a newer session or an in-flight `Attaching` transition on the same `tid`.
    pub(super) fn detach_session(&mut self, tid: &str, sid: &str) -> Vec<String> {
        let mut evicted = Vec::new();
        if !sid.is_empty() {
            for slot in self.slots.values_mut() {
                if slot.attach.session_id() == Some(sid) {
                    slot.attach = TargetAttachState::Detached;
                    slot.configured = false;
                    evicted.push(sid.to_string());
                    if let TargetRole::AllowedStep {
                        ref mut eval_failures,
                    } = slot.role
                    {
                        *eval_failures = 0;
                    }
                }
            }
            if evicted.is_empty() {
                evicted.push(sid.to_string());
            }
        } else if !tid.is_empty()
            && let Some(slot) = self.slots.get_mut(tid)
            && let TargetAttachState::Attached(existing_sid) = &slot.attach
        {
            if !existing_sid.is_empty() {
                evicted.push(existing_sid.clone());
            }
            slot.attach = TargetAttachState::Detached;
            slot.configured = false;
            if let TargetRole::AllowedStep {
                ref mut eval_failures,
            } = slot.role
            {
                *eval_failures = 0;
            }
        }
        evicted
    }

    /// Handle `Target.targetDestroyed(tid)`. If `tid` was `Primary`, automatically promotes
    /// the next `AllowedStep` target (preferring one with an active attached session), falling
    /// back to a `DemotedPrimary` target if no `AllowedStep` exists.
    pub(super) fn destroy_target(&mut self, tid: &str) -> RemovedTargetOutcome {
        let mut out = RemovedTargetOutcome::default();
        if tid.is_empty() {
            return out;
        }
        let was_primary = self.is_primary(tid);
        out.was_primary = was_primary;
        if let Some(slot) = self.slots.remove(tid)
            && let Some(sid) = slot.attach.session_id()
        {
            out.evicted_sids.push(sid.to_string());
        }
        if was_primary {
            self.primary_id = None;
            // Deterministically promote the highest-priority remaining tab (Attached AllowedStep >
            // AllowedStep > Attached DemotedPrimary > DemotedPrimary, tie-broken deterministically
            // by target_id instead of arbitrary HashMap iteration order).
            let rank = |s: &TargetSlot| -> Option<u8> {
                match (&s.role, s.attach.session_id().is_some()) {
                    (TargetRole::AllowedStep { .. }, true) => Some(0),
                    (TargetRole::AllowedStep { .. }, false) => Some(1),
                    (TargetRole::DemotedPrimary, true) => Some(2),
                    (TargetRole::DemotedPrimary, false) => Some(3),
                    _ => None,
                }
            };
            let next_tid = self
                .slots
                .iter()
                .filter_map(|(k, s)| rank(s).map(|r| (r, k)))
                .min_by(|(ra, ka), (rb, kb)| ra.cmp(rb).then_with(|| ka.cmp(kb)))
                .map(|(_, k)| k.clone());

            if let Some(pt) = next_tid {
                if let Some(slot) = self.slots.get_mut(&pt) {
                    slot.role = TargetRole::Primary;
                }
                self.primary_id = Some(pt.clone());
                self.visited_primaries.insert(pt);
                out.promoted_new_primary = true;
            }
        }
        out
    }

    /// Reset non-primary targets when reusing an existing Chromium window for a new capture URL.
    /// Returns `(stale_target_ids, evicted_session_ids)`.
    pub(super) fn reset_for_new_session(&mut self) -> (Vec<String>, Vec<String>) {
        let primary = self.primary_id.clone().unwrap_or_default();
        let mut stale = Vec::new();
        let mut evicted_sids = Vec::new();
        for (t, slot) in &self.slots {
            if !t.is_empty() && *t != primary {
                stale.push(t.clone());
                if let Some(sid) = slot.attach.session_id() {
                    evicted_sids.push(sid.to_string());
                }
            }
        }
        for vt in &self.visited_primaries {
            if !vt.is_empty() && *vt != primary && !stale.contains(vt) {
                stale.push(vt.clone());
            }
        }
        self.slots
            .retain(|t, _| !primary.is_empty() && t == &primary);
        self.visited_primaries.clear();
        if !primary.is_empty() {
            self.visited_primaries.insert(primary);
        }
        (stale, evicted_sids)
    }

    /// Clear all targets & tracking state on `terminate_proc`.
    pub(super) fn clear_all(&mut self) {
        self.slots.clear();
        self.primary_id = None;
        self.visited_primaries.clear();
        self.creating_primary = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn target_registry_enforces_role_mutual_exclusion_and_single_primary_invariant() {
        let mut reg = TargetRegistry::new();
        let exp = Instant::now() + Duration::from_secs(6);

        // 1. Grace popup -> promoted to Primary via begin_primary_bind never remains in GracePopup
        assert!(reg.mark_grace_popup("T1", exp, None).0);
        assert!(reg.is_grace_popup("T1"));
        assert!(!reg.is_allowed_page("T1"));

        let (tok1, prev1) = reg.begin_primary_bind("T1").expect("bind token");
        assert!(prev1.is_none());
        assert!(reg.is_primary("T1"));
        assert!(reg.is_attaching_primary("T1"));
        assert!(!reg.is_grace_popup("T1"));
        assert!(reg.is_allowed_page("T1"));
        // Concurrent duplicate bind for T1 is rejected while Attaching
        assert!(reg.begin_primary_bind("T1").is_none());
        // Attempting to mark active Primary as GracePopup is ignored
        assert!(!reg.mark_grace_popup("T1", exp, None).0);
        assert!(!reg.is_grace_popup_expired("T1", exp));

        assert_eq!(
            reg.finish_primary_bind("T1", "S1".into(), tok1),
            (true, None)
        );
        assert_eq!(reg.primary_id(), "T1");
        assert_eq!(reg.primary_session(), "S1");
        assert!(reg.begin_primary_bind("T1").is_none());

        // 2. AllowedStep promotion replaces GracePopup cleanly and is immune to grace reap
        assert!(reg.mark_grace_popup("T2", exp, Some("S2")).0);
        assert!(reg.is_subframe("T2"));
        let (was_grace, need_cfg, replaced) = reg.promote_allowed_step("T2", Some("S2"));
        assert!(was_grace);
        assert!(need_cfg);
        assert!(replaced.is_none());
        assert!(!reg.is_grace_popup("T2"));
        assert!(reg.is_allowed_page("T2"));
        assert!(!reg.is_subframe("T2"));
        assert_eq!(reg.allowed_step_session("T2"), Some("S2"));
        assert!(!reg.is_grace_popup_expired("T2", exp));

        // 3. Destroying Primary automatically promotes attached AllowedStep T2 -> Primary
        let out = reg.destroy_target("T1");
        assert!(out.was_primary);
        assert!(out.promoted_new_primary);
        assert_eq!(out.evicted_sids, vec!["S1".to_string()]);
        assert_eq!(reg.primary_id(), "T2");
        assert_eq!(reg.primary_session(), "S2");
        assert!(reg.has_visited_primary("T2"));
    }

    #[test]
    fn demoted_primary_is_excluded_from_step_polling_but_usable_as_destroy_fallback() {
        let mut reg = TargetRegistry::new();
        reg.set_primary("T1", Some("S1"));
        reg.promote_allowed_step("T2", Some("S2"));
        assert!(reg.promote_step_to_primary("T2", "S2"));

        assert_eq!(reg.primary_id(), "T2");
        assert!(reg.is_demoted_primary("T1"));
        assert!(reg.is_allowed_page("T1"));
        assert!(reg.allowed_step_sessions().is_empty());
        assert_eq!(
            reg.other_attached_step_targets("T2"),
            vec!["T1".to_string()]
        );

        // Repeated targetInfoChanged on DemotedPrimary must not re-promote it to AllowedStep
        let (was_grace, need_cfg, _) = reg.promote_allowed_step("T1", None);
        assert!(!was_grace);
        assert!(!need_cfg);
        assert!(reg.is_demoted_primary("T1"));
        assert!(reg.allowed_step_sessions().is_empty());

        // Detaching and re-attaching DemotedPrimary resets `configured` and requests re-configuration
        assert_eq!(reg.detach_session("T1", "S1"), vec!["S1".to_string()]);
        assert!(!reg.is_configured("T1"));
        let (was_grace_re, need_cfg_re, _) = reg.promote_allowed_step("T1", Some("S1-NEW"));
        assert!(!was_grace_re);
        assert!(need_cfg_re);
        assert!(reg.is_demoted_primary("T1"));
        assert!(reg.is_configured("T1"));

        // Closing T2 falls back to DemotedPrimary T1
        let out = reg.destroy_target("T2");
        assert!(out.was_primary);
        assert!(out.promoted_new_primary);
        assert_eq!(reg.primary_id(), "T1");
        assert_eq!(reg.primary_session(), "S1-NEW");
    }

    #[test]
    fn detach_session_matches_strict_sid_and_never_clobbers_attaching_or_newer_session() {
        let mut reg = TargetRegistry::new();
        reg.set_primary("T1", Some("S-NEW"));

        // Stale detach with old sid must NOT detach S-NEW
        let evicted = reg.detach_session("T1", "S-OLD");
        assert_eq!(evicted, vec!["S-OLD".to_string()]);
        assert_eq!(reg.primary_session(), "S-NEW");

        // Matching sid detaches cleanly
        let evicted = reg.detach_session("T1", "S-NEW");
        assert_eq!(evicted, vec!["S-NEW".to_string()]);
        assert_eq!(reg.primary_session(), "");

        // Empty sid must NOT clobber in-flight Attaching state
        assert!(reg.begin_primary_bind("T1").is_some());
        assert!(reg.is_attaching_primary("T1"));
        assert!(reg.detach_session("T1", "").is_empty());
        assert!(reg.is_attaching_primary("T1"));
    }

    #[test]
    fn non_primary_bind_attaching_guard_and_eval_failure_preservation() {
        let mut reg = TargetRegistry::new();
        reg.set_primary("T1", Some("S1"));
        let (_, need_bind, _) = reg.promote_allowed_step("T2", None);
        assert!(need_bind);
        assert!(reg.is_allowed_step_detached("T2"));

        let NonPrimaryBindAction::AttachNow(tok2) = reg.begin_non_primary_bind("T2") else {
            panic!("expected AttachNow");
        };
        assert!(!reg.is_allowed_step_detached("T2"));
        // Concurrent bind & targetInfoChanged while Attaching are suppressed
        assert_eq!(reg.begin_non_primary_bind("T2"), NonPrimaryBindAction::Skip);
        let (_, need_bind_again, _) = reg.promote_allowed_step("T2", None);
        assert!(!need_bind_again);

        assert_eq!(reg.finish_allowed_attach("T2", "S2", tok2), (true, None));
        assert_eq!(
            reg.begin_non_primary_bind("T2"),
            NonPrimaryBindAction::AlreadyAttached("S2".into())
        );

        // Eval failure counter survives repeated targetInfoChanged on same session
        assert!(!reg.record_sub_target_eval_error("T2", "S2", false, 3));
        assert_eq!(reg.eval_failures("T2"), 1);
        reg.promote_allowed_step("T2", None);
        assert_eq!(reg.eval_failures("T2"), 1);
        reg.promote_allowed_step("T2", Some("S2"));
        assert_eq!(reg.eval_failures("T2"), 1);
        // Only a genuinely new session resets eval_failures and reports replaced old sid
        let (_, _, replaced) = reg.promote_allowed_step("T2", Some("S2-NEW"));
        assert_eq!(replaced.as_deref(), Some("S2"));
        assert_eq!(reg.eval_failures("T2"), 0);

        // finish_allowed_attach fails closed for removed targets
        assert_eq!(
            reg.finish_allowed_attach("T-GONE", "S-GONE", tok2),
            (false, None)
        );
    }

    #[test]
    fn non_primary_promoted_to_primary_mid_attach_completes_and_rolls_back_via_bind_token() {
        // Case A: AllowedStep T2 is promoted to Primary while attach is in flight -> completes cleanly!
        let mut reg = TargetRegistry::new();
        reg.set_primary("T1", Some("S1"));
        reg.promote_allowed_step("T2", None);
        let NonPrimaryBindAction::AttachNow(tok_a) = reg.begin_non_primary_bind("T2") else {
            panic!("expected AttachNow");
        };
        let out = reg.destroy_target("T1");
        assert!(out.promoted_new_primary);
        assert_eq!(reg.primary_id(), "T2");
        assert!(reg.is_attaching_primary("T2"));

        assert_eq!(reg.finish_allowed_attach("T2", "S2", tok_a), (true, None));
        assert_eq!(reg.primary_session(), "S2");
        assert!(reg.is_configured("T2"));
        assert!(reg.has_visited_primary("T2"));

        // Case B: AllowedStep T3 promoted to Primary mid-attach, then task drops/fails -> guard clears Attaching!
        let mut reg2 = TargetRegistry::new();
        reg2.set_primary("T1", Some("S1"));
        reg2.promote_allowed_step("T3", None);
        let NonPrimaryBindAction::AttachNow(tok_b) = reg2.begin_non_primary_bind("T3") else {
            panic!("expected AttachNow");
        };
        reg2.destroy_target("T1");
        assert!(reg2.is_attaching_primary("T3"));
        reg2.finish_attaching_guard("T3", tok_b);
        assert!(!reg2.is_attaching_primary("T3"));
        assert!(
            reg2.begin_primary_bind("T3").is_some(),
            "T3 must be re-bindable after guard clears Attaching"
        );

        // Case C: Failed attach error path also resets Attaching(tok_c) on promoted Primary
        let mut reg3 = TargetRegistry::new();
        reg3.set_primary("T1", Some("S1"));
        reg3.promote_allowed_step("T4", None);
        let NonPrimaryBindAction::AttachNow(tok_c) = reg3.begin_non_primary_bind("T4") else {
            panic!("expected AttachNow");
        };
        reg3.destroy_target("T1");
        assert!(reg3.is_attaching_primary("T4"));
        assert!(
            reg3.clear_configured_and_detach_for_token("T4", tok_c)
                .is_none()
        );
        assert!(!reg3.is_attaching_primary("T4"));
        assert!(!reg3.is_configured("T4"));
    }

    #[test]
    fn round3_stale_bind_token_never_clobbers_live_session_or_resurrects_detached_slot() {
        let mut reg = TargetRegistry::new();
        reg.set_primary("T1", Some("S1"));
        reg.promote_allowed_step("T2", None);

        // 1. Stale non-primary bind failure must NEVER clobber a newer attached session
        let NonPrimaryBindAction::AttachNow(tok1) = reg.begin_non_primary_bind("T2") else {
            panic!("expected AttachNow");
        };
        let (_, _, _) = reg.promote_allowed_step("T2", Some("S2-LIVE"));
        assert!(
            reg.clear_configured_and_detach_for_token("T2", tok1)
                .is_none()
        );
        assert_eq!(
            reg.allowed_step_session("T2"),
            Some("S2-LIVE"),
            "stale token rollback must not detach newer live session"
        );

        // 2. Detaching an Attaching target prevents stale finish_allowed_attach / finish_primary_bind
        //    from resurrecting the detached session
        reg.detach_session("T2", "S2-LIVE");
        assert_eq!(
            reg.finish_allowed_attach("T2", "S2-STALE", tok1),
            (false, None)
        );
        assert!(reg.allowed_step_session("T2").is_none());

        // 3. begin_primary_bind returns prior non-primary flat session ID so caller can evict it
        reg.promote_allowed_step("T3", Some("S3-OLD"));
        let (ptok, prev_sid) = reg.begin_primary_bind("T3").expect("primary bind token");
        assert_eq!(prev_sid.as_deref(), Some("S3-OLD"));
        reg.finish_attaching_guard("T3", ptok);
        assert_eq!(
            reg.finish_primary_bind("T3", "S3-STALE".into(), ptok),
            (false, None),
            "detached primary slot must reject stale finish_primary_bind"
        );
    }
}
