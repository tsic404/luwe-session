use std::collections::BTreeSet;

use crate::ids::Id;
use crate::schema::{Counter, InputSourcesRecord, Reason, Ref, Startup};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputSourcesSnapshot {
    pub cursor: Id,
    pub sequence: Counter,
    pub record: InputSourcesRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventOutcome {
    Unchanged,
    Changed(Startup),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    ForeignLogin,
    Invalid(String),
    StaleSequence { previous: u64, received: u64 },
    Gap { expected: u64, received: u64 },
    Conflict { sequence: u64 },
    NotInitialized,
    MissingShellGeneration,
    AmbiguousDomain,
}

pub struct SourceTracker {
    login: Ref,
    session_generation: Id,
    shell_generation: Option<Id>,
    current: Option<InputSourcesRecord>,
    last_sequence: Option<u64>,
    cursor: Option<Id>,
    fault_reason: Option<Reason>,
}

impl SourceTracker {
    pub fn new(login: Ref, session_generation: Id) -> Self {
        Self {
            login,
            session_generation,
            shell_generation: None,
            current: None,
            last_sequence: None,
            cursor: None,
            fault_reason: None,
        }
    }

    pub fn login(&self) -> &Ref {
        &self.login
    }

    pub fn session_generation(&self) -> &Id {
        &self.session_generation
    }

    pub fn shell_generation(&self) -> Option<&Id> {
        self.shell_generation.as_ref()
    }

    pub fn cursor(&self) -> Option<&Id> {
        self.cursor.as_ref()
    }

    pub fn last_sequence(&self) -> Option<u64> {
        self.last_sequence
    }

    pub fn current_record(&self) -> Option<&InputSourcesRecord> {
        self.current.as_ref()
    }

    pub fn is_faulted(&self) -> bool {
        self.fault_reason.is_some()
    }

    pub fn set_shell_generation(&mut self, shell_generation: Id) -> Option<Startup> {
        self.shell_generation = Some(shell_generation);
        self.current_startup()
    }

    pub fn apply_read(
        &mut self,
        snapshot: InputSourcesSnapshot,
    ) -> Result<Option<Startup>, SourceError> {
        self.validate_record(&snapshot.record)?;
        if snapshot.sequence.get() == 0 {
            return Err(SourceError::Invalid(
                "input source sequence starts at 1".into(),
            ));
        }
        if let Some(previous) = self.last_sequence {
            if snapshot.sequence.get() < previous {
                return Err(SourceError::StaleSequence {
                    previous,
                    received: snapshot.sequence.get(),
                });
            }
            if snapshot.sequence.get() == previous
                && self.current.as_ref() != Some(&snapshot.record)
            {
                return Err(SourceError::Conflict { sequence: previous });
            }
        }
        self.current = Some(snapshot.record);
        self.last_sequence = Some(snapshot.sequence.get());
        self.cursor = Some(snapshot.cursor);
        self.fault_reason = None;
        Ok(self.current_startup())
    }

    pub fn apply_event(
        &mut self,
        sequence: Counter,
        record: InputSourcesRecord,
    ) -> Result<EventOutcome, SourceError> {
        self.validate_record(&record)?;
        if self.fault_reason.is_some() {
            return Err(SourceError::NotInitialized);
        }
        let Some(previous) = self.last_sequence else {
            return Err(SourceError::NotInitialized);
        };
        let incoming = sequence.get();
        if incoming == previous {
            if self.current.as_ref() == Some(&record) {
                return Ok(EventOutcome::Unchanged);
            }
            return Err(SourceError::Conflict { sequence: incoming });
        }
        if incoming != previous.saturating_add(1) {
            return Err(SourceError::Gap {
                expected: previous.saturating_add(1),
                received: incoming,
            });
        }
        self.current = Some(record);
        self.last_sequence = Some(incoming);
        let startup = self
            .current_startup()
            .ok_or(SourceError::MissingShellGeneration)?;
        Ok(EventOutcome::Changed(startup))
    }

    /// Marks every previously known seat binding unavailable without retaining
    /// any old address, as required when the source subscription is lost or
    /// discontinuous.
    pub fn invalidate(&mut self, reason: Reason) -> Option<Startup> {
        self.fault_reason = Some(reason);
        self.current_startup()
    }

    pub fn current_startup(&self) -> Option<Startup> {
        let shell_generation = self.shell_generation.clone()?;
        let current = self.current.as_ref()?;
        let seats = match self.fault_reason {
            Some(reason) => current
                .seats
                .iter()
                .map(|seat| seat.invalidate(reason))
                .collect(),
            None => current.seats.clone(),
        };
        let startup = Startup {
            login: self.login.clone(),
            shell_generation,
            session_generation: self.session_generation.clone(),
            seats,
        };
        debug_assert!(startup.validate().is_ok());
        Some(startup)
    }

    pub fn domain(&self) -> Result<Option<Ref>, SourceError> {
        let Some(current) = &self.current else {
            return Ok(None);
        };
        let Some(first) = current.seats.first() else {
            return Ok(None);
        };
        let mut domains = BTreeSet::new();
        for seat in &current.seats {
            domains.insert(seat.context.domain.clone());
        }
        if domains.len() > 1 {
            return Err(SourceError::AmbiguousDomain);
        }
        Ok(Some(first.context.domain.clone()))
    }

    fn validate_record(&self, record: &InputSourcesRecord) -> Result<(), SourceError> {
        if record.login != self.login {
            return Err(SourceError::ForeignLogin);
        }
        record
            .validate()
            .map_err(|error| SourceError::Invalid(error.to_string()))?;
        let domains: BTreeSet<&Ref> = record
            .seats
            .iter()
            .map(|seat| &seat.context.domain)
            .collect();
        if domains.len() > 1 {
            return Err(SourceError::AmbiguousDomain);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::test_support::{bound, context, id, login_ref, seat_with_host, unavailable};
    use crate::schema::{Availability, Endpoint, PortalEndpoint, SeatBinding};

    fn tracker() -> SourceTracker {
        SourceTracker::new(login_ref(0x11, 0x12), id(0x13))
    }

    fn seat() -> SeatBinding {
        seat_with_host(login_ref(0x11, 0x12), id(0x15))
    }

    fn snapshot(sequence: u64, seats: Vec<SeatBinding>) -> InputSourcesSnapshot {
        InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(sequence),
            record: InputSourcesRecord {
                login: login_ref(0x11, 0x12),
                seats,
            },
        }
    }

    fn seat_with_capture(recorder: Availability<Endpoint>, screenshot_owner: &str) -> SeatBinding {
        let mut seat = seat();
        seat.screenshot = bound(PortalEndpoint {
            bus_socket_path: "/run/user/1000/bus".into(),
            owner: screenshot_owner.into(),
            generation: id(0x71),
        });
        seat.screencast = bound(PortalEndpoint {
            bus_socket_path: "/run/user/1000/bus".into(),
            owner: ":1.43".into(),
            generation: id(0x72),
        });
        seat.recorder = recorder;
        seat
    }

    #[test]
    fn applies_a_full_read_then_consecutive_events() {
        let mut tracker = tracker();
        tracker
            .apply_read(snapshot(10, vec![seat()]))
            .expect("read");
        assert!(tracker.current_startup().is_none());
        let startup = tracker
            .set_shell_generation(id(0x14))
            .expect("startup after shell generation");
        assert_eq!(startup.shell_generation, id(0x14));
        assert_eq!(startup.seats.len(), 1);

        let outcome = tracker
            .apply_event(
                Counter(11),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![seat()],
                },
            )
            .expect("event");
        assert!(matches!(outcome, EventOutcome::Changed(_)));
        assert_eq!(tracker.last_sequence(), Some(11));
    }

    #[test]
    fn rejects_foreign_logins_gaps_and_conflicting_repeats() {
        let mut tracker = tracker();
        let foreign = InputSourcesSnapshot {
            cursor: id(0x91),
            sequence: Counter(1),
            record: InputSourcesRecord {
                login: login_ref(0x21, 0x22),
                seats: vec![seat()],
            },
        };
        assert_eq!(tracker.apply_read(foreign), Err(SourceError::ForeignLogin));

        tracker
            .apply_read(snapshot(10, vec![seat()]))
            .expect("read");
        tracker.set_shell_generation(id(0x14));
        let unchanged = tracker
            .apply_event(
                Counter(10),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![seat()],
                },
            )
            .expect("duplicate");
        assert_eq!(unchanged, EventOutcome::Unchanged);

        let mut changed = seat();
        changed.recorder = bound(Endpoint {
            socket_path: "/run/user/1000/recorder.sock".into(),
            generation: id(0x73),
        });
        assert!(matches!(
            tracker.apply_event(
                Counter(10),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![changed.clone()],
                }
            ),
            Err(SourceError::Conflict { sequence: 10 })
        ));
        assert!(matches!(
            tracker.apply_event(
                Counter(12),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![changed],
                }
            ),
            Err(SourceError::Gap {
                expected: 11,
                received: 12
            })
        ));
    }

    #[test]
    fn stopping_only_recorder_preserves_valid_screenshot_registration() {
        let mut tracker = tracker();
        let initial = seat_with_capture(
            bound(Endpoint {
                socket_path: "/run/user/1000/recorder.sock".into(),
                generation: id(0x73),
            }),
            ":1.42",
        );
        tracker
            .apply_read(snapshot(1, vec![initial]))
            .expect("read");
        tracker.set_shell_generation(id(0x14));

        let recorder_stopped = seat_with_capture(unavailable(Reason::NotReady), ":1.42");
        let EventOutcome::Changed(startup) = tracker
            .apply_event(
                Counter(2),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![recorder_stopped],
                },
            )
            .expect("event")
        else {
            panic!("expected a replacement startup");
        };
        assert_eq!(startup.seats[0].screenshot.bound().unwrap().owner, ":1.42");
        assert!(startup.seats[0].screencast.is_bound());
        assert!(matches!(
            startup.seats[0].recorder,
            Availability::Unavailable {
                reason: Reason::NotReady
            }
        ));
    }

    #[test]
    fn portal_owner_change_replaces_the_endpoint_generation_in_full() {
        let mut tracker = tracker();
        tracker
            .apply_read(snapshot(
                1,
                vec![seat_with_capture(unavailable(Reason::NotReady), ":1.42")],
            ))
            .expect("read");
        tracker.set_shell_generation(id(0x14));
        let EventOutcome::Changed(startup) = tracker
            .apply_event(
                Counter(2),
                InputSourcesRecord {
                    login: login_ref(0x11, 0x12),
                    seats: vec![seat_with_capture(unavailable(Reason::NotReady), ":1.77")],
                },
            )
            .expect("event")
        else {
            panic!("expected replacement");
        };
        let screenshot = startup.seats[0].screenshot.bound().unwrap();
        assert_eq!(screenshot.owner, ":1.77");
        assert!(!serde_json::to_string(&startup).unwrap().contains(":1.42"));
    }

    #[test]
    fn source_loss_invalidates_every_seat_without_old_addresses_and_read_restores() {
        let mut tracker = tracker();
        tracker
            .apply_read(snapshot(
                1,
                vec![seat_with_capture(
                    bound(Endpoint {
                        socket_path: "/run/user/1000/recorder.sock".into(),
                        generation: id(0x73),
                    }),
                    ":1.42",
                )],
            ))
            .expect("read");
        tracker.set_shell_generation(id(0x14));
        let lost = tracker
            .invalidate(Reason::AuthorityUnavailable)
            .expect("invalidated startup");
        for seat in &lost.seats {
            assert!(!seat.host.is_bound());
            assert!(!seat.screenshot.is_bound());
            assert!(!seat.screencast.is_bound());
            assert!(!seat.recorder.is_bound());
        }
        assert!(!serde_json::to_string(&lost).unwrap().contains("bus"));

        let restored = tracker
            .apply_read(snapshot(
                3,
                vec![seat_with_capture(unavailable(Reason::NotReady), ":1.42")],
            ))
            .expect("read after recovery")
            .expect("restored startup");
        assert!(restored.seats[0].host.is_bound());
        assert!(restored.seats[0].screenshot.is_bound());
        assert!(!tracker.is_faulted());
    }

    #[test]
    fn a_full_read_cannot_replace_a_sequence_with_different_content() {
        let mut tracker = tracker();
        tracker
            .apply_read(snapshot(4, vec![seat()]))
            .expect("initial read");
        let mut changed = seat();
        changed.recorder = bound(Endpoint {
            socket_path: "/run/user/1000/recorder.sock".into(),
            generation: id(0x73),
        });
        assert_eq!(
            tracker.apply_read(snapshot(4, vec![changed])),
            Err(SourceError::Conflict { sequence: 4 })
        );
        assert!(tracker
            .apply_read(snapshot(4, vec![seat()]))
            .expect("identical read")
            .is_none());
    }

    #[test]
    fn domain_requires_one_consistent_domain_for_the_login() {
        let mut tracker = tracker();
        tracker.apply_read(snapshot(1, vec![seat()])).expect("read");
        assert_eq!(
            tracker.domain().expect("domain"),
            Some(context(login_ref(0x11, 0x12)).domain)
        );

        let mut second = seat();
        second.context.seat =
            crate::schema::Ref::new(crate::schema::RefKind::Seat, id(0x43), id(0x44));
        second.context.domain =
            crate::schema::Ref::new(crate::schema::RefKind::Domain, id(0x33), id(0x34));
        assert_eq!(
            tracker.apply_read(snapshot(2, vec![seat(), second])),
            Err(SourceError::AmbiguousDomain)
        );
    }
}
