use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use axum_login::{login_required, permission_required};
use axum_typed_multipart::{TryFromMultipart, TypedMultipart};
use nanoid::nanoid;
use redis::AsyncCommands;
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::{NotSet, Set},
    ColumnTrait, EntityTrait, QueryFilter,
    TryInsertResult::{Conflicted, Inserted},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{
    AppState,
    argon_hasher::{hash, verify},
    constants::{REDIS_EXPIRY, get_redis_set_options},
    entities::{self, prelude::User, sea_orm_active_enums::Roles, user},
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
struct UpdatePasswordBody {
    old_password: String,
    new_password: String,
    confirm: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct UpdateUserPasswordBody {
    admin_password: String,
    new_password: String,
    confirm: String,
}

#[derive(TryFromMultipart)]
struct UpdateSelfProfileBody {
    username: String,
    email: String,
    job: String,
    extension: String,
    #[form_data(limit = "1MB")]
    avatar: Option<Bytes>,
}

#[derive(Serialize, Deserialize, Clone)]
struct UpdateUserRoleBody {
    role: Roles,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct UserResponse {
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

    match User::insert(new_user)
        .on_conflict_do_nothing_on([user::Column::Username])
        .exec_with_returning(&state.db)
        .await
    {
        Ok(Inserted(user)) => {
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
        Ok(Conflicted) => (
            StatusCode::BAD_REQUEST,
            "Username is conflicted with other user",
        )
            .into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server error: Failed to create user",
        )
            .into_response(),
    }
}

async fn login(mut auth_session: AuthSession, Json(body): Json<Credentials>) -> impl IntoResponse {
    let user = match auth_session.authenticate(body).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return (StatusCode::UNAUTHORIZED, "Invalid username or password").into_response();
        }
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

async fn profile(session: AuthSession) -> impl IntoResponse {
    let user_response = UserResponse::from(session.user.unwrap());
    (StatusCode::OK, Json(user_response)).into_response()
}

async fn get_user(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let mut redis = state.redis.clone();

    let cached_user: Option<String> = match redis.get_ex(format!("user_{}", id), REDIS_EXPIRY).await
    {
        Ok(user) => user,
        Err(e) => {
            warn!("Failed to get user {} from Redis cache: {}", id, e);
            None
        }
    };

    if let Some(user_str) = cached_user {
        if let Ok(user) = serde_json::from_str::<entities::user::Model>(&user_str) {
            let user_response = UserResponse::from(user);
            return (StatusCode::OK, Json(user_response)).into_response();
        }
    }

    match User::find_by_id(&id).one(&state.db).await {
        Ok(Some(user)) => {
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
            (StatusCode::OK, Json(user_response)).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "User not found").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Failed to fetch user").into_response(),
    }
}

async fn update_password(
    session: AuthSession,
    State(state): State<AppState>,
    Json(body): Json<UpdatePasswordBody>,
) -> impl IntoResponse {
    let UpdatePasswordBody {
        old_password,
        new_password,
        confirm,
    } = body;

    if new_password != confirm {
        return (
            StatusCode::BAD_REQUEST,
            "New password and confirm password are not same",
        );
    }

    let user_current = session.user.unwrap();
    let old_hashed_password = &user_current.password;
    if verify(old_password, old_hashed_password).await.is_err() {
        return (StatusCode::BAD_REQUEST, "Old password is not correct");
    }

    let mut new_user: user::ActiveModel = user_current.into();
    let new_hashed_password = hash(new_password).await.unwrap();
    new_user.password = Set(new_hashed_password);

    match new_user.update(&state.db).await {
        Ok(updated_user) => {
            let mut redis = state.redis.clone();
            let result: Result<(), redis::RedisError> = redis
                .set_options(
                    format!("user_{}", updated_user.id),
                    serde_json::to_string(&updated_user).unwrap(),
                    get_redis_set_options(),
                )
                .await;
            if let Err(e) = result {
                warn!(
                    "Failed to update cache for user {} in Redis: {}",
                    updated_user.id, e
                );
            }
            (StatusCode::OK, "Password updated successfully")
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to update user password",
        ),
    }
}

async fn update_user_password(
    session: AuthSession,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserPasswordBody>,
) -> impl IntoResponse {
    let UpdateUserPasswordBody {
        admin_password,
        new_password,
        confirm,
    } = body;

    if new_password != confirm {
        return (
            StatusCode::BAD_REQUEST,
            "New password and confirm password are not same",
        )
            .into_response();
    }

    let user_current = session.user.unwrap();
    let old_hashed_password = &user_current.password;
    if verify(admin_password, old_hashed_password).await.is_err() {
        return (StatusCode::BAD_REQUEST, "Old password is not correct").into_response();
    }

    let mut new_user: user::ActiveModel = match User::find_by_id(&id).one(&state.db).await {
        Ok(Some(user)) => user.into(),
        Ok(None) => return (StatusCode::BAD_REQUEST, "User not found").into_response(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to fetch the user",
            )
                .into_response();
        }
    };

    let new_hashed_password = hash(new_password).await.unwrap();
    new_user.password = Set(new_hashed_password);

    match new_user.update(&state.db).await {
        Ok(updated_user) => {
            let mut redis = state.redis.clone();
            let result: Result<(), redis::RedisError> = redis
                .set_options(
                    format!("user_{}", updated_user.id),
                    serde_json::to_string(&updated_user).unwrap(),
                    get_redis_set_options(),
                )
                .await;
            if let Err(e) = result {
                warn!(
                    "Failed to update cache for user {} in Redis: {}",
                    updated_user.id, e
                );
            }
            (StatusCode::OK, "Password updated successfully").into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to update user password",
        )
            .into_response(),
    }
}

async fn update_user_role(
    session: AuthSession,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserRoleBody>,
) -> impl IntoResponse {
    let UpdateUserRoleBody { role } = body;

    let cur_user = session.user.unwrap();
    if id == cur_user.id {
        return (StatusCode::BAD_REQUEST, "You can't modify your role!").into_response();
    }

    let mut new_user: user::ActiveModel = match User::find_by_id(&id).one(&state.db).await {
        Ok(Some(user)) => user.into(),
        Ok(None) => return (StatusCode::BAD_REQUEST, "User not found").into_response(),
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to fetch the user",
            )
                .into_response();
        }
    };
    new_user.role = Set(role);

    match new_user.update(&state.db).await {
        Ok(updated_user) => {
            let mut redis = state.redis.clone();
            let result: Result<(), redis::RedisError> = redis
                .set_options(
                    format!("user_{}", updated_user.id),
                    serde_json::to_string(&updated_user).unwrap(),
                    get_redis_set_options(),
                )
                .await;
            if let Err(e) = result {
                warn!(
                    "Failed to update cache for user {} in Redis: {}",
                    updated_user.id, e
                );
            }
            (StatusCode::OK, "Role updated successfully").into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to update user role",
        )
            .into_response(),
    }
}

async fn update_profile(
    session: AuthSession,
    State(state): State<AppState>,
    TypedMultipart(body): TypedMultipart<UpdateSelfProfileBody>,
) -> impl IntoResponse {
    let UpdateSelfProfileBody {
        username,
        email,
        job,
        extension,
        avatar,
    } = body;

    let user_current = session.user.unwrap();

    match User::find()
        .filter(user::Column::Email.eq(&username))
        .filter(user::Column::Id.ne(&user_current.id))
        .one(&state.db)
        .await
    {
        Ok(Some(_)) => {
            return (StatusCode::BAD_REQUEST, "User with new username exists").into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to update profile",
            )
                .into_response();
        }
        _ => (),
    }

    let mut new_user: user::ActiveModel = user_current.into();
    new_user = user::ActiveModel {
        username: Set(username),
        email: Set(email),
        job: Set(job),
        extension: Set(extension),
        avatar: if let Some(avat) = avatar {
            Set(Some(avat.to_vec()))
        } else {
            NotSet
        },
        ..new_user
    };

    match new_user.update(&state.db).await {
        Ok(updated_user) => {
            // Update cache (ignore errors - caching is best effort)
            let mut redis = state.redis.clone();
            let result: Result<(), redis::RedisError> = redis
                .set_options(
                    format!("user_{}", updated_user.id),
                    serde_json::to_string(&updated_user).unwrap(),
                    get_redis_set_options(),
                )
                .await;
            if let Err(e) = result {
                warn!(
                    "Failed to update cache for user {} in Redis: {}",
                    updated_user.id, e
                );
            }
            let user_response = UserResponse::from(updated_user);
            (StatusCode::OK, Json(user_response)).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to update profile",
        )
            .into_response(),
    }
}

async fn delete_user(
    session: AuthSession,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let user_current = session.user.unwrap();
    if id == user_current.id {
        return (StatusCode::BAD_REQUEST, "You can't delete your account").into_response();
    }

    match User::delete_by_id(&id).exec(&state.db).await {
        Ok(result) => {
            let mut redis = state.redis.clone();

            redis
                .del::<_, ()>(format!("user_{}", id.to_owned()))
                .await
                .ok();

            if result.rows_affected <= 0 {
                (StatusCode::BAD_REQUEST, "Couldn't find the user to delete").into_response()
            } else {
                (StatusCode::OK, "Successfully deleted the user").into_response()
            }
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Database operation failed",
        )
            .into_response(),
    }
}

pub fn user_router() -> Router<AppState> {
    let admin_required_router = Router::new()
        .route("/register", post(register))
        .route("/{id}/update_password", put(update_user_password))
        .route("/{id}/update_role", put(update_user_role))
        .route("/{id}/delete", delete(delete_user))
        .route_layer(permission_required!(AuthBackend, Roles::Admin));

    let login_required_router = Router::new()
        .route("/logout", get(logout))
        .route("/profile", get(profile))
        .route("/update_password", put(update_password))
        .route("/update_profile", put(update_profile))
        .route_layer(login_required!(AuthBackend));

    Router::new()
        .route("/login", post(login))
        .route("/{id}", get(get_user))
        .merge(admin_required_router)
        .merge(login_required_router)
}
