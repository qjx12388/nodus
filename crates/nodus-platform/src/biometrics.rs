use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BiometricKind {
    None,
    TouchId,
    FaceId,
    OpticId,
    WindowsHello,
    SystemPrompt,
}

#[derive(Debug, Error)]
pub enum BiometricError {
    #[error("biometric authentication unavailable on this device or session")]
    Unavailable,
    #[error("user cancelled biometric authentication")]
    Cancelled,
    #[error("biometric authentication failed: {0}")]
    Failed(String),
}

pub struct BiometricAuth;

impl BiometricAuth {
    /// Detect whether hardware/OS biometric authentication is available right now.
    pub fn available_kind() -> BiometricKind {
        platform_available_kind()
    }

    pub fn is_available() -> bool {
        Self::available_kind() != BiometricKind::None
    }

    /// Prompt the user for Touch ID / Face ID / Windows Hello authentication.
    pub fn authenticate(reason: &str) -> Result<(), BiometricError> {
        platform_authenticate(reason)
    }
}

#[cfg(target_os = "macos")]
#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {}

#[cfg(target_os = "macos")]
fn platform_available_kind() -> BiometricKind {
    use objc2::msg_send;
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use std::ptr::null_mut;

    let Some(cls) = AnyClass::get(c"LAContext") else {
        return BiometricKind::None;
    };
    unsafe {
        let ctx: *mut AnyObject = msg_send![cls, new];
        if ctx.is_null() {
            return BiometricKind::None;
        }
        // LAPolicyDeviceOwnerAuthenticationWithBiometrics = 1
        let can_eval: Bool = msg_send![ctx, canEvaluatePolicy: 1isize, error: null_mut::<*mut AnyObject>()];
        if can_eval.as_bool() {
            let biometry_type: isize = msg_send![ctx, biometryType];
            let kind = match biometry_type {
                1 => BiometricKind::TouchId,
                2 => BiometricKind::FaceId,
                4 => BiometricKind::OpticId,
                _ => BiometricKind::TouchId,
            };
            let _: () = msg_send![ctx, release];
            return kind;
        }
        let _: () = msg_send![ctx, release];
    }
    BiometricKind::None
}

#[cfg(target_os = "macos")]
fn platform_authenticate(reason: &str) -> Result<(), BiometricError> {
    use block2::RcBlock;
    use objc2::msg_send;
    use objc2::runtime::{AnyClass, AnyObject, Bool};
    use objc2_foundation::{NSError, NSString};
    use std::ptr::null_mut;
    use std::sync::mpsc;
    use std::time::Duration;

    if !BiometricAuth::is_available() {
        return Err(BiometricError::Unavailable);
    }
    let Some(cls) = AnyClass::get(c"LAContext") else {
        return Err(BiometricError::Unavailable);
    };
    let (tx, rx) = mpsc::channel::<Result<(), String>>();
    let ns_reason = NSString::from_str(reason);

    unsafe {
        let ctx: *mut AnyObject = msg_send![cls, new];
        if ctx.is_null() {
            return Err(BiometricError::Unavailable);
        }
        let can_eval: Bool = msg_send![ctx, canEvaluatePolicy: 1isize, error: null_mut::<*mut AnyObject>()];
        if !can_eval.as_bool() {
            let _: () = msg_send![ctx, release];
            return Err(BiometricError::Unavailable);
        }
        let block = RcBlock::new(move |success: Bool, err: *mut NSError| {
            if success.as_bool() {
                let _ = tx.send(Ok(()));
            } else if !err.is_null() {
                let desc = (*err).localizedDescription().to_string();
                let _ = tx.send(Err(desc));
            } else {
                let _ = tx.send(Err("biometric authentication denied".into()));
            }
        });
        let _: () = msg_send![ctx, evaluatePolicy: 1isize, localizedReason: &*ns_reason, reply: &*block];
        let _: () = msg_send![ctx, release];
    }

    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(msg)) => {
            if msg.to_lowercase().contains("cancel") {
                Err(BiometricError::Cancelled)
            } else {
                Err(BiometricError::Failed(msg))
            }
        }
        Err(_) => Err(BiometricError::Cancelled),
    }
}

#[cfg(not(target_os = "macos"))]
fn platform_available_kind() -> BiometricKind {
    BiometricKind::None
}

#[cfg(not(target_os = "macos"))]
fn platform_authenticate(_reason: &str) -> Result<(), BiometricError> {
    Err(BiometricError::Unavailable)
}
