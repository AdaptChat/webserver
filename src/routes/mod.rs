use crate::Response;
use axum::http::StatusCode;
use essence::{models::UserFlags, Error};

pub type RouteResult<T> = Result<Response<T>, Response<Error>>;
pub type NoContentResult = Result<StatusCode, Response<Error>>;

pub mod auth;
pub mod channels;
pub mod emojis;
pub mod guilds;
pub mod internal;
pub mod invites;
pub mod members;
pub mod messages;
pub mod roles;
pub mod users;

pub fn assert_not_bot_account(
    flags: UserFlags,
    message: &(impl ToString + ?Sized),
) -> Result<(), Response<Error>> {
    if flags.contains(UserFlags::BOT) {
        return Err(Response::from(Error::UnsupportedAuthMethod {
            message: message.to_string(),
        }));
    }

    Ok(())
}

/// Finalizes the revocation of tokens after their deletion was committed to the database, which
/// includes disconnecting all websocket sessions using them.
pub async fn revoke_sessions(user_id: u64, token_hashes: Vec<String>) -> essence::Result<()> {
    if token_hashes.is_empty() {
        return Ok(());
    }
    essence::cache::revoke_tokens(&token_hashes).await?;

    #[cfg(feature = "ws")]
    crate::amqp::publish_user_event(
        user_id,
        essence::ws::OutboundMessage::TokensRevoked { token_hashes },
    )
    .await?;

    Ok(())
}
