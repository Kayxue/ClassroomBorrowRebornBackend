use axum::Router;
use axum_login::{login_required, permission_required};

use crate::{AppState, entities::sea_orm_active_enums::Roles, login_system::AuthBackend};

pub fn reservation_router() -> Router<AppState> {
    // let admin_only_route = Router::new()
    //     // .route_layer(permission_required!(AuthBackend, Roles::Admin));

    // let login_required_route = Router::new()
    //     .route_layer(login_required!(AuthBackend));

    Router::new()
        // .merge(admin_only_route)
        // .merge(login_required_route)
}