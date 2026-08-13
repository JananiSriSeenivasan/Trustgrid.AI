from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from app.auth import authenticate_user, create_access_token, get_password_hash, get_current_user
from app.database.mongodb import users_collection
from app.models.user import Token, UserCreate, UserResponse, UserInDB

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=Token)
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password", headers={"WWW-Authenticate": "Bearer"})
    access_token = create_access_token(
        data={
            "sub": user.user_id,
            "email": user.email,
            "roles": user.roles,
            "organization_id": user.organization_id,
        }
    )
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/register", response_model=UserResponse)
def register_user(user: UserCreate):
    existing = users_collection.find_one({"email": user.email})
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email already registered")
    hashed_password = get_password_hash(user.password)
    result = users_collection.insert_one(
        {
            "email": user.email,
            "full_name": user.full_name,
            "hashed_password": hashed_password,
            "roles": ["user"],
            "is_active": True,
            "organization_id": "default_org",
            "created_at": datetime.now(timezone.utc),
        }
    )
    return UserResponse(
        user_id=str(result.inserted_id),
        email=user.email,
        full_name=user.full_name,
        roles=["user"],
        is_active=True,
        organization_id="default_org",
    )


@router.get("/me", response_model=UserResponse)
def read_users_me(current_user: UserInDB = Depends(get_current_user)):
    return UserResponse(
        user_id=current_user.user_id,
        email=current_user.email,
        full_name=current_user.full_name,
        roles=current_user.roles,
        is_active=current_user.is_active,
        organization_id=current_user.organization_id,
    )
