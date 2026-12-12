use axum::Router;
use axum_login::login_required;

use crate::{AppState, login_system::AuthBackend};

pub fn user_router() -> Router<AppState> {
    // let login_required_router = Router::new()
    //     .route_layer(login_required!(AuthBackend));

    Router::new()
        // .merge(login_required_router)
}