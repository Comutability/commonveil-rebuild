//! The passcode lock's rules, as the React screen has them (src/pages/app/Settings.jsx,
//! LockSection) and Secure Net's lock module sets them (MIN_PASSCODE_CHARS, IDLE_CHOICES).
//! Plain Rust, so they're tested without a browser.

pub const MIN_PASSCODE_CHARS: usize = 8;
pub const IDLE_CHOICES: [u32; 3] = [5, 15, 60];
pub const DEFAULT_IDLE: u32 = 15;

/// The option text for a lock-after choice.
pub fn idle_label(minutes: u32) -> String {
    if minutes == 60 { "1 hour without use".into() } else { format!("{minutes} minutes without use") }
}

/// Whether the submit button is enabled (the React screen: not busy, first long enough, second typed).
/// Length counts characters as JavaScript's `length` does: UTF-16 code units.
pub fn can_submit(busy: bool, first: &str, second: &str) -> bool {
    !busy && first.encode_utf16().count() >= MIN_PASSCODE_CHARS && !second.is_empty()
}

/// The check made on submit, before anything is encrypted.
pub fn check(first: &str, second: &str) -> Result<(), &'static str> {
    if first != second { Err("The two passcodes don't match.") } else { Ok(()) }
}

/// What's shown after a passcode is saved.
pub fn saved_message(was_on: bool) -> &'static str {
    if was_on { "Passcode changed." } else { "This browser is now locked with your passcode." }
}

pub const TURNED_OFF: &str = "The lock is off. Your keys are stored on this browser without it.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_match_the_react_screen() {
        assert_eq!(IDLE_CHOICES.map(idle_label), ["5 minutes without use", "15 minutes without use", "1 hour without use"]);
    }

    #[test]
    fn submit_needs_eight_characters_and_a_second_entry() {
        assert!(!can_submit(false, "1234567", "x"));
        assert!(can_submit(false, "12345678", "x"));
        assert!(!can_submit(false, "12345678", ""));
        assert!(!can_submit(true, "12345678", "12345678"));
        // Counted as JavaScript counts: an emoji is two units.
        assert!(can_submit(false, "😀😀😀😀", "x"));
    }

    #[test]
    fn mismatches_are_refused() {
        assert_eq!(check("a long passcode", "a long passcod"), Err("The two passcodes don't match."));
        assert_eq!(check("same", "same"), Ok(()));
    }
}
