use std::time::Duration;

use plugin_sdk::public_dto::ConfirmationRequest;

pub struct ConfirmationPrompt {
    pub request: ConfirmationRequest,
    pub title: String,
    pub summary: String,
    pub targets: Vec<String>,
    pub config_revision: u64,
}

pub trait ConfirmationBackend: Send + Sync + 'static {
    fn confirm(&self, prompt: ConfirmationPrompt) -> bool;
}

pub const CONFIRMATION_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(windows)]
pub struct WindowsMessageBoxConfirmation;

#[cfg(windows)]
impl ConfirmationBackend for WindowsMessageBoxConfirmation {
    fn confirm(&self, prompt: ConfirmationPrompt) -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MB_DEFBUTTON2, MB_ICONWARNING, MB_OKCANCEL, MB_SETFOREGROUND, MB_TOPMOST, MessageBoxW,
        };

        let detail = format!(
            "{}\n\n{}\n目标：{}{}\nconfigRevision: {}",
            prompt.title,
            prompt.summary,
            prompt.targets.join("\n- "),
            if prompt.targets.is_empty() {
                "（无）"
            } else {
                ""
            },
            prompt.config_revision
        );
        let text: Vec<u16> = detail.encode_utf16().chain([0]).collect();
        let caption: Vec<u16> = "pCryoxy 安全确认".encode_utf16().chain([0]).collect();
        // SAFETY: both buffers are NUL terminated and live for the call.
        let result = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_ICONWARNING | MB_OKCANCEL | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
            )
        };
        is_ok_cancel_accepted(result)
    }
}

#[cfg(windows)]
const fn is_ok_cancel_accepted(result: i32) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::IDOK;

    result == IDOK
}

#[cfg(test)]
pub struct TestConfirmation(pub bool);

#[cfg(test)]
impl ConfirmationBackend for TestConfirmation {
    fn confirm(&self, _: ConfirmationPrompt) -> bool {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn ok_cancel_accepts_only_idok() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{IDCANCEL, IDOK, IDYES};

        assert!(is_ok_cancel_accepted(IDOK));
        assert!(!is_ok_cancel_accepted(IDCANCEL));
        assert!(!is_ok_cancel_accepted(IDYES));
        assert!(!is_ok_cancel_accepted(0));
    }

    #[test]
    fn non_interactive_confirmation_is_injected() {
        assert!(TestConfirmation(true).confirm(ConfirmationPrompt {
            request: ConfirmationRequest::RemoveGroup {
                group_id: "1".to_owned(),
            },
            title: "title".to_owned(),
            summary: "summary".to_owned(),
            targets: Vec::new(),
            config_revision: 1,
        }));
        assert!(!TestConfirmation(false).confirm(ConfirmationPrompt {
            request: ConfirmationRequest::RemoveNodes {
                node_ids: vec!["1".to_owned()],
            },
            title: "title".to_owned(),
            summary: "summary".to_owned(),
            targets: vec!["node".to_owned()],
            config_revision: 1,
        }));
    }
}
