"""  
    Phần 1:
        - Khối code gây lỗi là hàm get_current_user
        -  get_unverified_claims() không an toàn vì phương thức này bỏ qua việc kiểm tra 
        Signature của JWT -> Kẻ tấn công có thể sửa đổi payload bên trong token. Phương thức 
        này cũng không xác thực thời gian hết hạn củ token. Code hiện tại chỉ lấy username từ 
        token rồi tra cứu trong USERS mà không kiểm tra xem người dùng đó có đang ở trạng thái
        hoạt động (is_active == True) hay không -> tài khoản bị khóa vẫn truy cập được hệ thống.

Test case           | Mô tả                                                             | Kết quả mong đợi                  |  Kết quả thực tế
Token hợp lệ        | Gọi API với token hợp lệ của alice.                               | 200 OK (trả về thông tin user)    |  200 OK
Token hết hạn       | Tạo token hết hạn (?expired=true) cho alice và gọi /users/me.     | 401 Unauthorized                  |  200 OK
Tài khoản bị khóa   | Tạo token cho bob (is_active = False) và gọi /users/me.           | 403 Forbidden                     |  200 OK
"""



from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status

from fastapi.security import OAuth2PasswordBearer

from jose import jwt

app = FastAPI()


SECRET_KEY = "training-secret-key"

ALGORITHM = "HS256"


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


USERS = {
    "alice": {
        "username": "alice",
        "full_name": "Alice Nguyen",
        "role": "user",
        "is_active": True,
    },
    "bob": {
        "username": "bob",
        "full_name": "Bob Tran",
        "role": "user",
        "is_active": False,
    },
}


@app.get("/issue-token/{username}")
def issue_token(username: str, expired: bool = False):

    if username not in USERS:

        raise HTTPException(status_code=404, detail="User not found")

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=-5 if expired else 30)

    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


def get_current_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:

        # Đọc dữ liệu token nhưng không kiểm tra chữ ký và thời hạn.

        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])

    except Exception:

        raise credentials_exception

    username = payload.get("sub")
    if username is None:
        raise credentials_exception

    user = USERS.get(username)

    if user is None:

        raise credentials_exception

    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Inactive user"
        )

    return user


@app.get("/users/me")
def read_current_user(current_user: dict = Depends(get_current_user)):

    return current_user