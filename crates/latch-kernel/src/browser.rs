//! Browser action policy: SEAM C3's matrix as one pure function.
//!
//! The relay host describes each browser operation by its consequence class;
//! the provider answers allow, gate or deny from the policy level and what it
//! knows about the agent, Identity and origin. This module holds only that
//! decision. Grants, approvals and their storage live in `latch`.
//!
//! The rules are written as a set of findings combined by precedence (deny,
//! then human step, then ask, then allow), so adding a rule to `guards` can
//! only make an answer stricter, never looser. An arm of
//! `consequence_default` can do either.

/// A policy level, with the same names and meaning in latch and Relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    /// Every guard on.
    Strict,
    /// The consequence defaults.
    Default,
    /// A person's scoped relaxation. Applies only to what it names.
    Trusted,
}

/// What a browser operation can cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Read,
    Navigate,
    Input,
    Submit,
    Login,
    Pay,
    Send,
    Delete,
    /// Anything the relay host could not classify with confidence.
    Unknown,
}

impl Class {
    /// Classes a standing grant never covers: below an effective level of
    /// `Trusted`, every operation of these asks a person, is a human step or
    /// is denied.
    #[must_use]
    pub const fn never_standing(self) -> bool {
        matches!(self, Self::Pay | Self::Send | Self::Delete | Self::Unknown)
    }

    const fn moves_money(self) -> bool {
        matches!(self, Self::Pay | Self::Send | Self::Delete)
    }
}

/// How a login action gets its credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LoginKind {
    /// Loads a login the relay host already holds.
    Restore,
    /// Enters credentials. The descriptor's default.
    #[default]
    Credentials,
}

/// What a person must do about a gated operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateKind {
    /// A person approves or denies.
    Ask,
    /// A person does the step themselves.
    HumanStep,
}

/// Why a browser operation is denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// A rule refuses it at every level, such as typing into a password field
    /// with the type switch off.
    Policy,
    /// The adapter's amount exceeds the remaining spend cap.
    CapExceeded,
}

/// The answer for one browser operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserVerdict {
    Allow,
    Gate(GateKind),
    Deny(DenyReason),
}

impl BrowserVerdict {
    /// Strictness rank: deny, then human step, then ask, then allow.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Gate(GateKind::Ask) => 1,
            Self::Gate(GateKind::HumanStep) => 2,
            Self::Deny(_) => 3,
        }
    }

    /// The stricter of two verdicts. Between two denials the first is kept.
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// What the provider knows about one operation.
///
/// `adapter`, `password_field` and `login` come from the action descriptor;
/// every other field is provider state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Facts {
    /// A standing grant covers the agent, Identity and origin.
    pub site_granted: bool,
    /// A standing grant also covers this class.
    pub standing_grant: bool,
    /// A site adapter read amount, currency, destination and account.
    pub adapter: bool,
    /// The input goes to a password field.
    pub password_field: bool,
    /// The Identity's type-passwords switch is on.
    pub type_switch: bool,
    /// For a login: restore or credentials.
    pub login: LoginKind,
    /// At `Trusted`, the person's relaxation names this route or Identity.
    pub relaxed: bool,
    /// The adapter's amount exceeds the remaining spend cap.
    pub over_cap: bool,
    /// The relaxation lifts spend caps too.
    pub caps_lifted: bool,
    /// The adapter reports a currency other than the cap's.
    pub cap_currency_differs: bool,
}

/// The decision for one operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BrowserDecision {
    pub verdict: BrowserVerdict,
    /// For an `Ask` gate: a person approving it leaves a standing grant for
    /// the agent, Identity, origin and class. Always false otherwise.
    pub approval_grants_standing: bool,
}

/// The level that actually applies: `Trusted` covers only what the person's
/// relaxation names, and anything else is decided as at `Default`.
#[must_use]
pub const fn effective_level(level: Level, facts: &Facts) -> Level {
    match level {
        Level::Trusted if !facts.relaxed => Level::Default,
        other => other,
    }
}

/// Decides one browser operation (SEAM C3's policy matrix).
#[must_use]
pub fn decide(level: Level, class: Class, facts: &Facts) -> BrowserDecision {
    let level = effective_level(level, facts);
    let (by_level, standing) = consequence_default(level, class, facts);
    let verdict = guards(level, class, facts)
        .into_iter()
        .flatten()
        .fold(by_level, BrowserVerdict::stricter);
    let approval_grants_standing =
        standing && verdict == BrowserVerdict::Gate(GateKind::Ask) && !class.never_standing();
    BrowserDecision {
        verdict,
        approval_grants_standing,
    }
}

/// Rules that hold at every level, `Trusted` included, unless the person's
/// relaxation lifts them explicitly.
fn guards(level: Level, class: Class, facts: &Facts) -> [Option<BrowserVerdict>; 3] {
    let caps_apply = !(level == Level::Trusted && facts.caps_lifted);
    let money = class.moves_money() && facts.adapter && caps_apply;
    [
        // Whatever the class: a fill classified as a login still types the
        // password.
        (facts.password_field && !facts.type_switch)
            .then_some(BrowserVerdict::Deny(DenyReason::Policy)),
        (money && facts.over_cap).then_some(BrowserVerdict::Deny(DenyReason::CapExceeded)),
        // v1 caps only in the cap's own currency.
        (money && facts.cap_currency_differs).then_some(BrowserVerdict::Gate(GateKind::HumanStep)),
    ]
}

/// The consequence default for `class` at `level`, and whether approving its
/// gate leaves a standing grant.
fn consequence_default(level: Level, class: Class, facts: &Facts) -> (BrowserVerdict, bool) {
    const ALLOW: (BrowserVerdict, bool) = (BrowserVerdict::Allow, false);
    const ASK: (BrowserVerdict, bool) = (BrowserVerdict::Gate(GateKind::Ask), false);
    const ASK_ONCE: (BrowserVerdict, bool) = (BrowserVerdict::Gate(GateKind::Ask), true);
    const HUMAN: (BrowserVerdict, bool) = (BrowserVerdict::Gate(GateKind::HumanStep), false);

    // A class grant counts only below `Strict`, where every guard is on and
    // only a granted site opens anything.
    let standing = level == Level::Default && facts.standing_grant && !class.never_standing();
    match (level, class) {
        (Level::Trusted, _) => ALLOW,
        (Level::Strict, Class::Read | Class::Navigate | Class::Input) if facts.site_granted => {
            ALLOW
        }
        (Level::Strict, Class::Read | Class::Navigate | Class::Input | Class::Submit) => ASK,
        (Level::Strict, Class::Login) => match facts.login {
            LoginKind::Restore => ASK,
            LoginKind::Credentials => HUMAN,
        },
        (Level::Default, Class::Read) => ALLOW,
        (Level::Default, Class::Navigate | Class::Input) => {
            if facts.site_granted || standing {
                ALLOW
            } else {
                ASK_ONCE
            }
        }
        (Level::Default, Class::Submit) => {
            if standing {
                ALLOW
            } else {
                ASK_ONCE
            }
        }
        (Level::Default, Class::Login) => match facts.login {
            LoginKind::Restore => ALLOW,
            LoginKind::Credentials if standing => ALLOW,
            LoginKind::Credentials => ASK_ONCE,
        },
        (_, Class::Pay | Class::Send | Class::Delete) if facts.adapter => ASK,
        (_, Class::Pay | Class::Send | Class::Delete | Class::Unknown) => HUMAN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEVELS: [Level; 3] = [Level::Strict, Level::Default, Level::Trusted];
    const CLASSES: [Class; 9] = [
        Class::Read,
        Class::Navigate,
        Class::Input,
        Class::Submit,
        Class::Login,
        Class::Pay,
        Class::Send,
        Class::Delete,
        Class::Unknown,
    ];

    /// Fails to compile when a level or class is added, so that it is added
    /// to the arrays above too and the laws below stay exhaustive.
    const fn listed(level: Level, class: Class) {
        match level {
            Level::Strict | Level::Default | Level::Trusted => {}
        }
        match class {
            Class::Read
            | Class::Navigate
            | Class::Input
            | Class::Submit
            | Class::Login
            | Class::Pay
            | Class::Send
            | Class::Delete
            | Class::Unknown => {}
        }
    }
    const _: () = listed(LEVELS[0], CLASSES[0]);

    fn every_facts() -> impl Iterator<Item = Facts> {
        (0u16..1 << 10).map(|bits| {
            let bit = |n: u16| bits & (1 << n) != 0;
            Facts {
                site_granted: bit(0),
                standing_grant: bit(1),
                adapter: bit(2),
                password_field: bit(3),
                type_switch: bit(4),
                login: if bit(5) {
                    LoginKind::Restore
                } else {
                    LoginKind::Credentials
                },
                relaxed: bit(6),
                over_cap: bit(7),
                caps_lifted: bit(8),
                cap_currency_differs: bit(9),
            }
        })
    }

    fn every_case() -> impl Iterator<Item = (Level, Class, Facts)> {
        LEVELS.into_iter().flat_map(|level| {
            CLASSES
                .into_iter()
                .flat_map(move |class| every_facts().map(move |f| (level, class, f)))
        })
    }

    #[test]
    fn a_standing_grant_never_covers_pay_send_delete_or_unknown() {
        for (level, class, facts) in every_case().filter(|(_, c, _)| c.never_standing()) {
            let with = decide(
                level,
                class,
                &Facts {
                    standing_grant: true,
                    ..facts
                },
            );
            let without = decide(
                level,
                class,
                &Facts {
                    standing_grant: false,
                    ..facts
                },
            );
            assert_eq!(with, without, "{level:?} {class:?} {facts:?}");
            assert!(!with.approval_grants_standing);
        }
    }

    #[test]
    fn a_grant_never_makes_an_answer_stricter() {
        for (level, class, facts) in every_case() {
            let base = decide(level, class, &facts).verdict.rank();
            for wider in [
                Facts {
                    site_granted: true,
                    ..facts
                },
                Facts {
                    standing_grant: true,
                    ..facts
                },
                Facts {
                    relaxed: true,
                    ..facts
                },
            ] {
                assert!(
                    decide(level, class, &wider).verdict.rank() <= base,
                    "{level:?} {class:?} {facts:?} -> {wider:?}"
                );
            }
        }
    }

    #[test]
    fn trusted_without_the_relaxation_is_default() {
        for (_, class, facts) in every_case().filter(|(l, _, f)| *l == Level::Trusted && !f.relaxed)
        {
            assert_eq!(
                decide(Level::Trusted, class, &facts),
                decide(Level::Default, class, &facts),
                "{class:?} {facts:?}"
            );
        }
    }

    #[test]
    fn strict_is_never_looser_than_default() {
        for (_, class, facts) in every_case().filter(|(l, _, _)| *l == Level::Strict) {
            assert!(
                decide(Level::Strict, class, &facts).verdict.rank()
                    >= decide(Level::Default, class, &facts).verdict.rank(),
                "{class:?} {facts:?}"
            );
        }
    }

    #[test]
    fn a_password_field_without_the_switch_is_denied_at_every_level() {
        for (level, class, facts) in every_case() {
            let facts = Facts {
                password_field: true,
                type_switch: false,
                ..facts
            };
            assert_eq!(
                decide(level, class, &facts).verdict,
                BrowserVerdict::Deny(DenyReason::Policy),
                "{level:?} {class:?} {facts:?}"
            );
        }
    }

    #[test]
    fn a_cap_changes_only_pay_send_and_delete() {
        for (level, class, facts) in
            every_case().filter(|(_, c, _)| !matches!(c, Class::Pay | Class::Send | Class::Delete))
        {
            let under_cap = Facts {
                over_cap: false,
                cap_currency_differs: false,
                ..facts
            };
            assert_eq!(
                decide(level, class, &facts),
                decide(level, class, &under_cap),
                "{level:?} {class:?} {facts:?}"
            );
        }
    }

    #[test]
    fn a_class_grant_never_changes_a_strict_answer() {
        for (_, class, facts) in every_case().filter(|(l, _, _)| *l == Level::Strict) {
            assert_eq!(
                decide(
                    Level::Strict,
                    class,
                    &Facts {
                        standing_grant: true,
                        ..facts
                    }
                ),
                decide(
                    Level::Strict,
                    class,
                    &Facts {
                        standing_grant: false,
                        ..facts
                    }
                ),
                "{class:?} {facts:?}"
            );
        }
    }

    #[test]
    fn spend_caps_hold_for_every_money_class_unless_a_relaxation_lifts_them() {
        let money = [Class::Pay, Class::Send, Class::Delete];
        for (level, class, facts) in every_case().filter(|(_, c, f)| {
            money.contains(c) && f.adapter && !(f.password_field && !f.type_switch)
        }) {
            let lifted = effective_level(level, &facts) == Level::Trusted && facts.caps_lifted;
            let verdict = decide(level, class, &facts).verdict;
            if lifted {
                // Lifted caps: the amount and its currency change nothing.
                let free = Facts {
                    over_cap: false,
                    cap_currency_differs: false,
                    ..facts
                };
                assert_eq!(
                    verdict,
                    decide(level, class, &free).verdict,
                    "{level:?} {class:?} {facts:?}"
                );
            }
            let expected = if lifted {
                None
            } else if facts.over_cap {
                Some(BrowserVerdict::Deny(DenyReason::CapExceeded))
            } else if facts.cap_currency_differs {
                Some(BrowserVerdict::Gate(GateKind::HumanStep))
            } else {
                None
            };
            if let Some(expected) = expected {
                assert_eq!(verdict, expected, "{level:?} {class:?} {facts:?}");
            }
        }
    }

    #[test]
    fn only_an_ask_can_leave_a_standing_grant() {
        for (level, class, facts) in every_case() {
            let d = decide(level, class, &facts);
            if d.approval_grants_standing {
                assert_eq!(d.verdict, BrowserVerdict::Gate(GateKind::Ask));
                assert_eq!(effective_level(level, &facts), Level::Default);
            }
        }
    }
}
