use axum_login::{login_required, permission_required};

pub fn reservation_router() -> Router<AppState> {
    let admin_only_route = Router::new()
        .route_layer(permission_required!(AuthBackend, Role::Admin));

    let login_required_route = Router::new()
        .route_layer(login_required!(AuthBackend));

    Router::new()
        .merge(admin_only_route)
        .merge(login_required_route)
}