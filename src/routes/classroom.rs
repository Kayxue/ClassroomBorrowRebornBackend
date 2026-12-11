use axum_login::permission_required;

pub fn classroom_router() -> Router<AppState> {
    let admin_only_route = Router::new()
        .route("/", post(create_classroom))
        .route("/{id}", put(update_classroom))
        .route("/{id}/photo", put(update_classroom_photo))
        .route("/{id}", delete(delete_classroom))
        .route_layer(permission_required!(AuthBackend, Role::Admin));

    Router::new()
        .route("/", get(list_classrooms))
        .route("/{id}", get(get_classroom))
        .merge(admin_only_route)
}
