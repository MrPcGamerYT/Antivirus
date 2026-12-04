//! Native Windows toast notifications with actionable buttons:
//! **[View Reason]**, **[Quarantine]**, **[Allow]**.
//!
//! On Windows, real WinRT `ToastNotificationManager` toasts are shown with a
//! `ToastActivated` handler that records the user's button choice; call
//! [`take_pending_actions`] to consume those choices (the shield can then
//! quarantine / allow / print the reason).
//!
//! On other platforms the notification is rendered to the console so the
//! shield's behavior stays observable during development and CI.

use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ToastError {
    #[error("failed to show notification: {0}")]
    Show(String),
}

/// Button the user pressed on a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastAction {
    ViewReason,
    Quarantine,
    Allow,
}

/// A recorded notification interaction awaiting processing by the shield.
#[derive(Debug, Clone)]
pub struct ToastActionEvent {
    pub action: ToastAction,
    /// Quarantine id or file path the notification referred to.
    pub context: String,
}

static PENDING: Mutex<Vec<ToastActionEvent>> = Mutex::new(Vec::new());

/// Drain user actions recorded by notification buttons.
pub fn take_pending_actions() -> Vec<ToastActionEvent> {
    PENDING
        .lock()
        .map(|mut p| std::mem::take(&mut *p))
        .unwrap_or_default()
}

// Used by the Windows activation handler (and unit tests).
#[allow(dead_code)]
fn record_action(args: &str) {
    // Arguments look like `view:<ctx>`, `quarantine:<ctx>`, `allow:<ctx>`.
    // `<ctx>` may itself contain ':' (Windows paths), so split only once.
    let Some((head, ctx)) = args.split_once(':') else {
        return;
    };
    let action = match head {
        "view" => ToastAction::ViewReason,
        "quarantine" => ToastAction::Quarantine,
        "allow" => ToastAction::Allow,
        _ => return,
    };
    if let Ok(mut pending) = PENDING.lock() {
        pending.push(ToastActionEvent {
            action,
            context: ctx.to_string(),
        });
    }
}

/// Alert that a threat was isolated.
pub fn notify_threat(path: &Path, summary: &str, quarantine_id: &str) -> Result<(), ToastError> {
    show_toast(
        "VanguardAV — Threat quarantined",
        &format!(
            "{}\nFile: {}\nQuarantine ID: {quarantine_id}",
            truncate(summary, 300),
            path.display()
        ),
        quarantine_id,
    )
}

/// Alert that a notice-level file (unlicensed app / optimizer) was explained.
pub fn notify_notice(path: &Path, verdict_label: &str, summary: &str) -> Result<(), ToastError> {
    show_toast(
        &format!("VanguardAV — {verdict_label}"),
        &format!("{}\nFile: {}", truncate(summary, 300), path.display()),
        &path.display().to_string(),
    )
}

/// Show a toast with the three actionable buttons.
pub fn show_toast(title: &str, body: &str, context: &str) -> Result<(), ToastError> {
    #[cfg(windows)]
    {
        windows_impl::show(title, body, context)
    }
    #[cfg(not(windows))]
    {
        // Console fallback: full notification body, buttons shown as a hint.
        println!("\n┌─ VANGUARD NOTIFICATION ─────────────────────────────");
        println!("│ {title}");
        for line in body.lines() {
            println!("│ {line}");
        }
        println!("│");
        println!("│ [View Reason]  [Quarantine]  [Allow]  (interactive on Windows)");
        println!("└────────────────────────────────────────────────────");
        let _ = context;
        Ok(())
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use windows::core::{HSTRING, Interface};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::UI::Notifications::{
        ToastActivatedEventArgs, ToastNotification, ToastNotificationManager,
    };

    /// AUMID of Windows PowerShell — a well-known trick that lets classic
    /// (unpackaged) Win32 processes raise real Action Center toasts.
    const AUMID: &str =
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe";

    /// Keep shown toasts alive so their Activated handlers stay registered.
    static KEEP_ALIVE: Mutex<Vec<ToastNotification>> = Mutex::new(Vec::new());

    fn escape_xml(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    pub(super) fn show(title: &str, body: &str, context: &str) -> Result<(), ToastError> {
        let xml = format!(
            r#"<toast activationType="background" scenario="default">
  <visual>
    <binding template="ToastGeneric">
      <text>{}</text>
      <text>{}</text>
    </binding>
  </visual>
  <actions>
    <action content="View Reason" activationType="background" arguments="view:{}"/>
    <action content="Quarantine" activationType="background" arguments="quarantine:{}"/>
    <action content="Allow" activationType="background" arguments="allow:{}"/>
  </actions>
</toast>"#,
            escape_xml(title),
            escape_xml(body),
            escape_xml(context),
            escape_xml(context),
            escape_xml(context),
        );

        let doc = XmlDocument::new()
            .map_err(|e| ToastError::Show(format!("XmlDocument: {e}")))?;
        doc.LoadXml(&HSTRING::from(&xml))
            .map_err(|e| ToastError::Show(format!("LoadXml: {e}")))?;
        let toast = ToastNotification::CreateToastNotification(&doc)
            .map_err(|e| ToastError::Show(format!("CreateToastNotification: {e}")))?;

        // Actionable buttons: record which one the user presses.
        let token = toast
            .Activated(&TypedEventHandler::<ToastNotification, windows::core::IInspectable>::new(
                move |_sender, args| {
                    if let Some(inner) = args {
                        if let Ok(casted) = inner.cast::<ToastActivatedEventArgs>() {
                            if let Ok(argstr) = casted.Arguments() {
                                record_action(&argstr.to_string());
                            }
                        }
                    }
                    Ok(())
                },
            ))
            .map_err(|e| ToastError::Show(format!("Activated handler: {e}")))?;
        let _ = token;

        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))
            .map_err(|e| ToastError::Show(format!("CreateToastNotifier: {e}")))?;
        notifier
            .Show(&toast)
            .map_err(|e| ToastError::Show(format!("Show: {e}")))?;

        if let Ok(mut keep) = KEEP_ALIVE.lock() {
            keep.push(toast);
            while keep.len() > 8 {
                keep.remove(0);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_parsing_and_draining() {
        // Simulate what the Windows handler records on a button press.
        record_action("quarantine:123e4567-e89b-12d3-a456-426614174000");
        record_action("view:C:\\Users\\bob\\Downloads\\crack.bat");
        record_action("allow:ignored-format");
        record_action("nonsense-no-colon");

        let actions = take_pending_actions();
        // `allow:ignored-format` has a colon so it parses; `nonsense` does not.
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].action, ToastAction::Quarantine);
        assert_eq!(actions[0].context, "123e4567-e89b-12d3-a456-426614174000");
        assert_eq!(actions[1].action, ToastAction::ViewReason);
        assert_eq!(actions[1].context, "C:\\Users\\bob\\Downloads\\crack.bat");
        assert_eq!(actions[2].action, ToastAction::Allow);
        // Drain is one-shot
        assert!(take_pending_actions().is_empty());
    }

    #[test]
    fn console_notification_works_off_windows() {
        let r = show_toast("Test", "Body line", "ctx");
        assert!(r.is_ok());
    }

    #[test]
    fn truncation() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("abcdefghij", 4), "abcd…");
    }
}
