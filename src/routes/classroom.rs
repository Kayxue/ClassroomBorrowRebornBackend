use axum::Router;
use axum_login::permission_required;

use crate::{AppState, entities::sea_orm_active_enums::Roles, login_system::AuthBackend};

pub fn classroom_router() -> Router<AppState> {
    // let admin_only_route = Router::new()
        // .route_layer(permission_required!(AuthBackend, Roles::Admin));

    Router::new()
        // .merge(admin_only_route)
}
