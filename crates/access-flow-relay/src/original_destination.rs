//! Safe Linux original-destination acquisition.

use std::error::Error;
use std::fmt;
use std::net::SocketAddrV4;

use access_flow::AccessFlowDestination;
use tokio::net::TcpStream;

/// Original-destination acquisition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalDestinationFailure {
    /// Transparent original-destination lookup is not implemented here.
    UnsupportedPlatform,
    /// The kernel did not provide an IPv4 original destination.
    Unavailable,
    /// The returned address or port failed Access Flow structural checks.
    InvalidDestination,
}

impl fmt::Display for OriginalDestinationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsupportedPlatform => "original destination unsupported on this platform",
            Self::Unavailable => "original destination unavailable",
            Self::InvalidDestination => "original destination is invalid",
        })
    }
}

impl Error for OriginalDestinationFailure {}

/// Acquires and validates the Linux IPv4 original destination.
///
/// # Errors
///
/// Returns only fixed categories and never retains an operating-system error.
#[cfg(target_os = "linux")]
pub fn original_destination(
    stream: &TcpStream,
) -> Result<AccessFlowDestination, OriginalDestinationFailure> {
    let destination = original_destination_address(stream)?;
    AccessFlowDestination::new(*destination.ip(), destination.port())
        .map_err(|_| OriginalDestinationFailure::InvalidDestination)
}

#[cfg(target_os = "linux")]
pub(crate) fn original_destination_address(
    stream: &TcpStream,
) -> Result<SocketAddrV4, OriginalDestinationFailure> {
    rustix::net::sockopt::ip_original_dst(stream)
        .map_err(|_| OriginalDestinationFailure::Unavailable)
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub(crate) fn original_destination_address(
    _stream: &TcpStream,
) -> Result<SocketAddrV4, OriginalDestinationFailure> {
    Err(OriginalDestinationFailure::UnsupportedPlatform)
}

/// Returns deterministic unsupported-platform failure away from Linux.
///
/// # Errors
///
/// Always returns [`OriginalDestinationFailure::UnsupportedPlatform`].
#[cfg(not(target_os = "linux"))]
pub fn original_destination(
    _stream: &TcpStream,
) -> Result<AccessFlowDestination, OriginalDestinationFailure> {
    Err(OriginalDestinationFailure::UnsupportedPlatform)
}
