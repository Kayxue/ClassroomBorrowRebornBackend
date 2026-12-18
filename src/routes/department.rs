use axum::{
    Json, Router,
    extract::{Path, State},
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use axum_login::permission_required;
use serde::{Deserialize, Serialize};

use crate::{AppState, entities::sea_orm_active_enums::Roles, login_system::AuthBackend};

#[derive(Serialize, Deserialize)]
struct CreateDepartmentBody {
    name: String,
    description: String,
    location: String,
}

async fn create_department(
    State(state): State<AppState>,
    Json(body): Json<CreateDepartmentBody>,
) -> impl IntoResponse {
}

async fn get_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
}

async fn get_departments(State(state): State<AppState>) -> impl IntoResponse {}

async fn update_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
}

async fn delete_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
}

pub fn department_router() -> Router<AppState> {
    let admin_required_router = Router::new()
        .route("/create", post(create_department))
        .route("/{id}/update", put(update_department))
        .route("/{id}/delete", delete(delete_department))
        .route_layer(permission_required!(AuthBackend, Roles::Admin));

    Router::new()
        .route("/", get(get_departments))
        .route("/{id}", get(get_department))
        .merge(admin_required_router)
}
