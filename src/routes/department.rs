use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post, put},
};
use axum_login::permission_required;
use nanoid::nanoid;
use redis::AsyncCommands;
use sea_orm::{
    ActiveModelTrait,
    ActiveValue::Set,
    ColumnTrait, EntityTrait, QueryFilter,
    TryInsertResult::{Conflicted, Inserted},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, to_value};

use crate::{
    AppState,
    entities::{
        department,
        prelude::{Department, User},
        sea_orm_active_enums::Roles,
        user,
    },
    login_system::{AuthBackend, AuthSession},
};

#[derive(Serialize, Deserialize)]
struct CreateUpdateDepartmentBody {
    name: String,
    description: String,
    location: String,
}

async fn create_department(
    State(state): State<AppState>,
    Json(body): Json<CreateUpdateDepartmentBody>,
) -> impl IntoResponse {
    let CreateUpdateDepartmentBody {
        name,
        description,
        location,
    } = body;

    let new_department = department::ActiveModel {
        id: Set(nanoid!()),
        name: Set(name),
        description: Set(description),
        location: Set(location),
    };

    match Department::insert(new_department)
        .on_conflict_do_nothing_on([department::Column::Name])
        .exec_with_returning(&state.db)
        .await
    {
        Ok(Inserted(department)) => (StatusCode::CREATED, Json(department)).into_response(),
        Ok(Conflicted) => (
            StatusCode::BAD_REQUEST,
            "Department name is conflicted with other department",
        )
            .into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Server error: Failed to create user",
        )
            .into_response(),
    }
}

async fn get_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match Department::find_by_id(&id)
        .find_with_related(User)
        .all(&state.db)
        .await
    {
        Ok(departments) => {
            if let Some((d, users)) = departments.first() {
                let mut department = to_value(d).unwrap();

                department["users"] = json!(users);

                return (StatusCode::OK, Json(department)).into_response();
            }
            (StatusCode::BAD_REQUEST, "Couldn't find this department.").into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to get departments",
        )
            .into_response(),
    }
}

async fn get_departments(State(state): State<AppState>) -> impl IntoResponse {
    match Department::find()
        .find_with_related(User)
        .all(&state.db)
        .await
    {
        Ok(departments) => (
            StatusCode::OK,
            Json(
                departments
                    .into_iter()
                    .map(|(d, users)| {
                        let mut department = to_value(d).unwrap();

                        department["users"] = json!(users);

                        department
                    })
                    .collect::<Value>(),
            ),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to get departments",
        )
            .into_response(),
    }
}

async fn update_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<CreateUpdateDepartmentBody>,
) -> impl IntoResponse {
    let CreateUpdateDepartmentBody {
        name,
        description,
        location,
    } = body;

    match Department::find()
        .filter(department::Column::Name.eq(&name))
        .filter(department::Column::Id.ne(&id))
        .one(&state.db)
        .await
    {
        Ok(Some(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                "Department with new department name exists",
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to update department",
            )
                .into_response();
        }
        _ => (),
    };

    match Department::find_by_id(id).one(&state.db).await {
        Ok(Some(department)) => {
            let department_active: department::ActiveModel = department.into();
            let new_department = department::ActiveModel {
                name: Set(name),
                description: Set(description),
                location: Set(location),
                ..department_active
            };

            match new_department.update(&state.db).await {
                Ok(update_department) => (StatusCode::OK, Json(update_department)).into_response(),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to update department",
                )
                    .into_response(),
            }
        }
        Ok(None) => (StatusCode::BAD_REQUEST, "Can't find this department").into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to update department",
        )
            .into_response(),
    }
}

async fn delete_department(
    State(state): State<AppState>,
    Path(id): Path<String>,
    session: AuthSession,
) -> impl IntoResponse {
    let current_user = session.user.unwrap();

    if current_user.department_id == id {
        return (
            StatusCode::BAD_REQUEST,
            "You can't delete the department you belong to",
        )
            .into_response();
    }

    let mut redis = state.redis.clone();

    let users_to_delete = match User::find()
        .filter(user::Column::DepartmentId.eq(&id))
        .all(&state.db)
        .await
    {
        Ok(users) => users,
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to fetch department users",
            )
                .into_response();
        }
    };

    match Department::delete_by_id(id).exec(&state.db).await {
        Ok(result) => {
            if result.rows_affected <= 0 {
                return (StatusCode::BAD_REQUEST, "Can't find the department").into_response();
            }

            tokio::spawn(async move {
                for user in users_to_delete {
                    redis
                        .del::<_, ()>(format!("user_{}", user.id.to_owned()))
                        .await
                        .ok();
                }
            });

            (StatusCode::OK, "Successfully deleted the department").into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Database operation failed",
        )
            .into_response(),
    }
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
