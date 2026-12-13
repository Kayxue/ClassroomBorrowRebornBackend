use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use axum_login::{login_required, permission_required};
use axum_typed_multipart::{TryFromMultipart, TypedMultipart};
use nanoid::nanoid;
use redis::AsyncCommands;
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::{NotSet, Set},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{
    AppState,
    argon_hasher::hash,
    constants::get_redis_set_options,
    entities::{sea_orm_active_enums::Roles, user},
    login_system::{AuthBackend, AuthSession, Credentials},
};

#[derive(TryFromMultipart)]
struct RegisterBody {
    username: String,
    email: String,
    password: String,
    department_id: String,
    job: String,
    extension: String,
    role: Roles,
    #[form_data(limit = "1MB")]
    avatar: Option<Bytes>,
}

#[derive(Serialize, Deserialize, Clone)]
struct UserResponse {
    pub id: String,
    pub username: String,
    pub email: String,
    pub department_id: String,
    pub job: String,
    pub extension: String,
    pub role: Roles,
}

impl From<user::Model> for UserResponse {
    fn from(user: user::Model) -> Self {
        Self {
            id: user.id,
            username: user.username,
            email: user.email,
            department_id: user.department_id,
            job: user.job,
            extension: user.extension,
            role: user.role,
        }
    }
}

async fn register(
    State(state): State<AppState>,
    TypedMultipart(body): TypedMultipart<RegisterBody>,
) -> impl IntoResponse {
    let RegisterBody {
        username,
        email,
        password,
        department_id,
        job,
        extension,
        role,
        avatar,
    } = body;

    let hashed_password = hash(password).await.unwrap();

    let new_user = user::ActiveModel {
        id: Set(nanoid!()),
        username: Set(username),
        email: Set(email),
        password: Set(hashed_password),
        department_id: Set(department_id),
        job: Set(job),
        extension: Set(extension),
        role: Set(role),
        avatar: if let Some(avat) = avatar {
            Set(Some(avat.to_vec()))
        } else {
            NotSet
        },
    };

    match new_user.insert(&state.db).await {
        Ok(user) => {
            let mut redis = state.redis.clone();
            let result: Result<(), redis::RedisError> = redis
                .set_options(
                    format!("user_{}", user.id),
                    serde_json::to_string(&user).unwrap(),
                    get_redis_set_options(),
                )
                .await;

            if let Err(e) = result {
                warn!("Failed to cache user {} in Redis: {}", user.id, e);
            }

            let user_response = UserResponse::from(user);
            (StatusCode::CREATED, Json(user_response)).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server error: Failed to create user",
        )
            .into_response(),
    }
}

async fn login(mut auth_session: AuthSession, Json(body): Json<Credentials>) -> impl IntoResponse {
    let user = match auth_session.authenticate(body).await {
        Ok(Some(user)) => user,
        Ok(None) => return (StatusCode::UNAUTHORIZED, "Invalid email or password").into_response(),
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response();
        }
    };

    if auth_session.login(&user).await.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to log in").into_response();
    }

    let user_response = UserResponse::from(user);
    (StatusCode::OK, Json(user_response)).into_response()
}

async fn logout(mut auth_session: AuthSession) -> impl IntoResponse {
    match auth_session.logout().await {
        Ok(_) => (StatusCode::OK, "Logged out successfully").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Failed to log out").into_response(),
    }
}

pub fn user_router() -> Router<AppState> {
    let admin_required_router = Router::new()
        .route("/register", post(register))
        .route_layer(permission_required!(AuthBackend, Roles::Admin));

    let login_required_router = Router::new()
        .route("/logout", get(logout))
        .route_layer(login_required!(AuthBackend));

    Router::new()
        .route("/login", post(login))
        .merge(admin_required_router)
        .merge(login_required_router)
}
