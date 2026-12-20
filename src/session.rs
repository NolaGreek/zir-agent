use crate::manifest::{ArgPolicy, CapSpec, HostManifest};
use crate::types::{Confidentiality, Diagnostic, Integrity, ValueType};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Deterministic failure reason emitted by the host-owned 3-lock session guard.
/// All session denials are hard policy failures (`repair: null`, non-retryable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLockError {
    /// Lock 1: cumulative UTF-8 bytes emitted via `Public` outbound tool arguments exceeded the cap.
    PublicBytesExceeded,
    /// Lock 2: cumulative invocations of `Public`-effect tools exceeded the cap.
    PublicCallsExceeded,
    /// Lock 3: tool is listed in `deny_if_session_untrusted` and the session has observed untrusted data.
    UntrustedSinkDenied,
}

impl SessionLockError {
    pub fn code(self) -> &'static str {
        match self {
            SessionLockError::PublicBytesExceeded => "E_SESSION_PUBLIC_BYTES_EXCEEDED",
            SessionLockError::PublicCallsExceeded => "E_SESSION_PUBLIC_CALLS_EXCEEDED",
            SessionLockError::UntrustedSinkDenied => "E_SESSION_UNTRUSTED_SINK",
        }
    }
}

impl fmt::Display for SessionLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Pure, copyable snapshot of session counters shared with zero-allocation Kani symbolic proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionCounters {
    pub public_bytes_used: usize,
    pub public_calls_used: usize,
    pub untrusted_seen: bool,
}

/// Returns `true` if reading a source capability with the given container and optional list-element
/// integrity labels exposes the session to `Integrity::Untrusted` data.
pub fn source_is_untrusted(container_integ: Integrity, elem_integ: Option<Integrity>) -> bool {
    container_integ == Integrity::Untrusted || elem_integ == Some(Integrity::Untrusted)
}

/// Pure helper matching `checker::tool_effect_bounds`:
/// - A zero-argument tool (`min_arg_conf == None`) has a `Public` side-effect bound (`true`).
/// - A tool with at least one `Public` argument (`Some(Confidentiality::Public)`) is `Public`-effect (`true`).
/// - An all-`Private` sink (`Some(Confidentiality::Private)`) is NOT `Public`-effect (`false`), so it
///   never consumes Lock 1 (`max_session_public_bytes`) or Lock 2 (`max_session_public_calls`).
pub fn is_public_effect_min_conf(min_arg_conf: Option<Confidentiality>) -> bool {
    match min_arg_conf {
        None => true,
        Some(Confidentiality::Public) => true,
        Some(Confidentiality::Private) => false,
    }
}

/// Classifies whether a declared manifest tool has a `Public` side-effect bound.
pub fn tool_is_public_effect(args: &BTreeMap<String, ArgPolicy>) -> bool {
    let mut min_conf: Option<Confidentiality> = None;
    for pol in args.values() {
        min_conf = Some(match min_conf {
            None => pol.max_conf,
            Some(cur) => {
                if pol.max_conf < cur {
                    pol.max_conf
                } else {
                    cur
                }
            }
        });
    }
    is_public_effect_min_conf(min_conf)
}

/// Pure, zero-allocation 3-lock transition kernel shared with Kani proofs.
///
/// Evaluation order (fail-closed, overflow-safe):
/// 1. Lock 3 (`sink_denied_when_untrusted`): if `counters.untrusted_seen && sink_denied_when_untrusted`,
///    returns `Err(SessionLockError::UntrustedSinkDenied)` before inspecting budgets or payloads.
/// 2. Lock 2 (`max_public_calls`): for `Public`-effect tools only, computes `checked_add(1)` and
///    enforces `<= max_public_calls` (overflow always fails closed).
/// 3. Lock 1 (`max_public_bytes`): for `Public`-effect tools only, computes `checked_add(public_arg_bytes)`
///    and enforces `<= max_public_bytes` (overflow always fails closed).
///
/// All-`Private` sinks (`is_public_effect == false`) never increment public call/byte counters and
/// cannot be blocked by Lock 1 or Lock 2 (avoiding private-data budget side channels).
pub fn check_session_call_locks(
    counters: SessionCounters,
    max_public_bytes: Option<usize>,
    max_public_calls: Option<usize>,
    sink_denied_when_untrusted: bool,
    is_public_effect: bool,
    public_arg_bytes: usize,
) -> Result<SessionCounters, SessionLockError> {
    if counters.untrusted_seen && sink_denied_when_untrusted {
        return Err(SessionLockError::UntrustedSinkDenied);
    }

    if !is_public_effect {
        return Ok(counters);
    }

    let next_calls = counters
        .public_calls_used
        .checked_add(1)
        .ok_or(SessionLockError::PublicCallsExceeded)?;
    if let Some(limit) = max_public_calls {
        if next_calls > limit {
            return Err(SessionLockError::PublicCallsExceeded);
        }
    }

    let next_bytes = counters
        .public_bytes_used
        .checked_add(public_arg_bytes)
        .ok_or(SessionLockError::PublicBytesExceeded)?;
    if let Some(limit) = max_public_bytes {
        if next_bytes > limit {
            return Err(SessionLockError::PublicBytesExceeded);
        }
    }

    Ok(SessionCounters {
        public_bytes_used: next_bytes,
        public_calls_used: next_calls,
        untrusted_seen: counters.untrusted_seen,
    })
}

/// Pure transactional turn-commit kernel shared with Kani proofs:
/// - On `turn_ok == true`, commits all staged counters and untrusted latch.
/// - On `turn_ok == false`, rolls back `public_bytes_used` and `public_calls_used` to `before`
///   while monotonically preserving `before.untrusted_seen || staged.untrusted_seen` so failed turns
///   that read untrusted sources (e.g. `E_RUNTIME_VALIDATE`) cannot clear or evade session taint.
pub fn commit_session_turn(
    before: SessionCounters,
    staged: SessionCounters,
    turn_ok: bool,
) -> SessionCounters {
    if turn_ok {
        staged
    } else {
        SessionCounters {
            public_bytes_used: before.public_bytes_used,
            public_calls_used: before.public_calls_used,
            untrusted_seen: before.untrusted_seen || staged.untrusted_seen,
        }
    }
}

/// SemVer-safe host-owned policy configuring the 3 multi-turn session locks.
/// Leaves `HostManifest` and `CapSpec` untouched for `1.x` compatibility.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionPolicy {
    /// Lock 1: maximum cumulative UTF-8 bytes allowed across `Public` outbound tool arguments.
    pub max_session_public_bytes: Option<usize>,
    /// Lock 2: maximum cumulative invocations allowed across `Public`-effect tools.
    pub max_session_public_calls: Option<usize>,
    /// Lock 3: manifest tool capability names blocked once the session has observed any `Untrusted` source.
    pub deny_if_session_untrusted: BTreeSet<String>,
}

impl SessionPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_session_public_bytes(mut self, max_bytes: usize) -> Self {
        self.max_session_public_bytes = Some(max_bytes);
        self
    }

    pub fn with_max_session_public_calls(mut self, max_calls: usize) -> Self {
        self.max_session_public_calls = Some(max_calls);
        self
    }

    pub fn with_deny_if_session_untrusted(mut self, tool_name: impl Into<String>) -> Self {
        self.deny_if_session_untrusted.insert(tool_name.into());
        self
    }

    /// Returns `true` if at least one of the 3 session locks is configured.
    pub fn is_active(&self) -> bool {
        self.max_session_public_bytes.is_some()
            || self.max_session_public_calls.is_some()
            || !self.deny_if_session_untrusted.is_empty()
    }
}

/// Host-owned, intentionally non-serialized session state tracking the 3 multi-turn locks.
///
/// Security boundary:
/// - Fields are private and cannot be constructed from or serialized to JSON/MCP payloads.
/// - Untrusted taint (`untrusted_seen`) is monotonic and never clears within a `SessionState`
///   instance; resetting requires the host to construct a fresh `SessionState::new()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionState {
    counters: SessionCounters,
}

impl SessionState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn public_bytes_used(&self) -> usize {
        self.counters.public_bytes_used
    }

    pub fn public_calls_used(&self) -> usize {
        self.counters.public_calls_used
    }

    pub fn untrusted_seen(&self) -> bool {
        self.counters.untrusted_seen
    }

    /// Host-only monotonic latch marking that untrusted input has entered the session.
    pub fn mark_untrusted_seen(&mut self) {
        self.counters.untrusted_seen = true;
    }

    pub(crate) fn stage(&self) -> Self {
        self.clone()
    }

    pub(crate) fn commit_ok(&mut self, staged: SessionState) {
        self.counters = commit_session_turn(self.counters, staged.counters, true);
    }

    pub(crate) fn commit_err(&mut self, staged: &SessionState) {
        self.counters = commit_session_turn(self.counters, staged.counters, false);
    }

    pub(crate) fn record_source_read(&mut self, spec: &CapSpec) {
        if let CapSpec::Source { out_ty, integ, .. } = spec {
            let elem_integ = match out_ty {
                ValueType::ListRecord { elem_integ, .. } => Some(*elem_integ),
                _ => None,
            };
            if source_is_untrusted(*integ, elem_integ) {
                self.counters.untrusted_seen = true;
            }
        }
    }

    pub(crate) fn check_and_record_call(
        &mut self,
        tool_name: &str,
        resolved_args: &[(String, String)],
        manifest: &HostManifest,
        policy: &SessionPolicy,
        line: usize,
    ) -> Result<(), Diagnostic> {
        let arg_policies = match manifest.caps.get(tool_name) {
            Some(CapSpec::Tool { args, .. }) => args,
            _ => return Ok(()),
        };

        let is_public_effect = tool_is_public_effect(arg_policies);
        let sink_denied_when_untrusted = policy.deny_if_session_untrusted.contains(tool_name);

        let mut public_arg_bytes: usize = 0;
        if is_public_effect {
            for (arg_name, arg_val) in resolved_args {
                if let Some(pol) = arg_policies.get(arg_name) {
                    if pol.max_conf == Confidentiality::Public {
                        public_arg_bytes = match public_arg_bytes.checked_add(arg_val.len()) {
                            Some(n) => n,
                            None => {
                                return Err(Diagnostic::new(
                                    SessionLockError::PublicBytesExceeded.code(),
                                    line,
                                    format!(
                                        "session public egress byte count overflowed on tool '{}'",
                                        tool_name
                                    ),
                                )
                                .with_help("reduce outbound Public argument payload size or split across a new host-authorized session"));
                            }
                        };
                    }
                }
            }
        }

        match check_session_call_locks(
            self.counters,
            policy.max_session_public_bytes,
            policy.max_session_public_calls,
            sink_denied_when_untrusted,
            is_public_effect,
            public_arg_bytes,
        ) {
            Ok(next) => {
                self.counters = next;
                Ok(())
            }
            Err(SessionLockError::UntrustedSinkDenied) => Err(Diagnostic::new(
                SessionLockError::UntrustedSinkDenied.code(),
                line,
                format!(
                    "tool '{}' is blocked by host session policy (deny_if_session_untrusted) because untrusted input was observed in this session",
                    tool_name
                ),
            )
            .with_help("host policy forbids calling this sink after untrusted data enters the session; do not retry")),
            Err(SessionLockError::PublicCallsExceeded) => Err(Diagnostic::new(
                SessionLockError::PublicCallsExceeded.code(),
                line,
                format!(
                    "tool '{}' exceeds host max_session_public_calls ({} already used, limit {:?})",
                    tool_name, self.counters.public_calls_used, policy.max_session_public_calls
                ),
            )
            .with_help("session public call budget is exhausted; do not retry")),
            Err(SessionLockError::PublicBytesExceeded) => Err(Diagnostic::new(
                SessionLockError::PublicBytesExceeded.code(),
                line,
                format!(
                    "tool '{}' exceeds host max_session_public_bytes ({} used + {} requested, limit {:?})",
                    tool_name,
                    self.counters.public_bytes_used,
                    public_arg_bytes,
                    policy.max_session_public_bytes
                ),
            )
            .with_help("session public byte budget is exhausted; do not retry")),
        }
    }
}
