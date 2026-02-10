# finance_app/main.py
import os
import time
import logging

from dotenv import load_dotenv
load_dotenv()
import re
import csv
import io
from datetime import datetime
from typing import Optional, Dict, List, Any
from enum import Enum
from decimal import Decimal, InvalidOperation
from collections import defaultdict

from fastapi import FastAPI, HTTPException, Depends, Request, Header
from fastapi.responses import StreamingResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator, Field, constr
import jwt
import bcrypt
import sqlite3
from contextlib import contextmanager
import threading

# Security configuration validation at startup
class SecurityConfig:
    def __init__(self):
        self.jwt_secret = os.environ.get('JWT_SECRET_KEY', '')
        self.api_key_salt = os.environ.get('API_KEY_SALT', '')
        self.db_path = os.environ.get('DB_PATH', 'finance.db')
        self.allowed_origins = os.environ.get('ALLOWED_ORIGINS', '').split(',')
        self.max_request_size = int(os.environ.get('MAX_REQUEST_SIZE_BYTES', '1048576'))
        self.rate_limit_per_minute = int(os.environ.get('RATE_LIMIT_PER_MINUTE', '60'))
        self.jwt_expiry_minutes = int(os.environ.get('JWT_EXPIRY_MINUTES', '60'))
        self.jwt_clock_skew_seconds = int(os.environ.get('JWT_CLOCK_SKEW_SECONDS', '30'))

        self._validate_all()

    def _validate_all(self):
        if not self.jwt_secret or len(self.jwt_secret) < 32:
            raise ValueError('JWT_SECRET_KEY must be set and at least 32 characters')
        if not self.api_key_salt or len(self.api_key_salt) < 16:
            raise ValueError('API_KEY_SALT must be set and at least 16 characters')
        if not self.allowed_origins or self.allowed_origins == ['']:
            raise ValueError('ALLOWED_ORIGINS must be explicitly set (comma-separated)')
        if '*' in self.allowed_origins:
            raise ValueError('ALLOWED_ORIGINS cannot contain wildcards')
        if self.max_request_size > 10485760:
            raise ValueError('MAX_REQUEST_SIZE_BYTES exceeds safe limit of 10MB')
        if self.rate_limit_per_minute < 1 or self.rate_limit_per_minute > 1000:
            raise ValueError('RATE_LIMIT_PER_MINUTE must be between 1 and 1000')

config = SecurityConfig()

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.middleware("http")
async def enforce_request_size(request: Request, call_next):
    content_length = request.headers.get('content-length')
    if content_length and int(content_length) > config.max_request_size:
        logger.warning(f"Request size {content_length} exceeds limit from {request.client.host}")
        return JSONResponse(
            status_code=413,
            content={"detail": "Request body too large"}
        )
    return await call_next(request)

@app.middleware("http")
async def enforce_content_type(request: Request, call_next):
    if request.method in ["POST", "PUT", "PATCH"]:
        content_type = request.headers.get('content-type', '')
        if not content_type.startswith('application/json'):
            logger.warning(f"Invalid content-type {content_type} from {request.client.host}")
            return JSONResponse(
                status_code=415,
                content={"detail": "Unsupported media type"}
            )
    return await call_next(request)

class Role(str, Enum):
    ADMIN = "admin"
    ACCOUNTANT = "accountant"
    VIEWER = "viewer"

class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.clients: Dict[str, List[float]] = defaultdict(list)
        self.lock = threading.Lock()
        self.last_cleanup = time.time()

    def is_allowed(self, client_id: str) -> bool:
        now = time.time()
        with self.lock:
            if now - self.last_cleanup > 300:
                self._cleanup(now)
                self.last_cleanup = now

            window_start = now - self.window_seconds
            self.clients[client_id] = [ts for ts in self.clients[client_id] if ts > window_start]

            if len(self.clients[client_id]) >= self.max_requests:
                return False

            self.clients[client_id].append(now)
            return True

    def _cleanup(self, now: float):
        cutoff = now - self.window_seconds - 60
        to_remove = [cid for cid, timestamps in self.clients.items()
                     if not timestamps or max(timestamps) < cutoff]
        for cid in to_remove:
            del self.clients[cid]

rate_limiter = RateLimiter(config.rate_limit_per_minute)

class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.local = threading.local()
        self._initialize_schema()

    def _get_connection(self):
        if not hasattr(self.local, 'conn'):
            self.local.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self.local.conn.row_factory = sqlite3.Row
        return self.local.conn

    @contextmanager
    def get_cursor(self):
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            yield cursor
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cursor.close()

    def _initialize_schema(self):
        with self.get_cursor() as cursor:
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS tenants (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(tenant_id, username),
                    FOREIGN KEY(tenant_id) REFERENCES tenants(id)
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS accounts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id INTEGER NOT NULL,
                    account_number TEXT NOT NULL,
                    account_name TEXT NOT NULL,
                    balance REAL NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    closed_at TIMESTAMP,
                    UNIQUE(tenant_id, account_number),
                    FOREIGN KEY(tenant_id) REFERENCES tenants(id)
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id INTEGER NOT NULL,
                    from_account_id INTEGER,
                    to_account_id INTEGER,
                    amount REAL NOT NULL,
                    transaction_type TEXT NOT NULL,
                    description TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    created_by INTEGER NOT NULL,
                    FOREIGN KEY(tenant_id) REFERENCES tenants(id),
                    FOREIGN KEY(from_account_id) REFERENCES accounts(id),
                    FOREIGN KEY(to_account_id) REFERENCES accounts(id),
                    FOREIGN KEY(created_by) REFERENCES users(id)
                )
            ''')
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id INTEGER,
                    details TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(tenant_id) REFERENCES tenants(id),
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            ''')

db = Database(config.db_path)

class AuthToken:
    @staticmethod
    def create(user_id: int, tenant_id: int, username: str, role: str) -> str:
        now = int(time.time())
        payload = {
            'user_id': user_id,
            'tenant_id': tenant_id,
            'username': username,
            'role': role,
            'iat': now,
            'nbf': now,
            'exp': now + (config.jwt_expiry_minutes * 60)
        }
        return jwt.encode(payload, config.jwt_secret, algorithm='HS256')

    @staticmethod
    def verify(token: str) -> Dict[str, Any]:
        try:
            payload = jwt.decode(
                token,
                config.jwt_secret,
                algorithms=['HS256'],
                options={
                    'require': ['exp', 'iat', 'nbf'],
                    'verify_exp': True,
                    'verify_iat': True,
                    'verify_nbf': True
                },
                leeway=config.jwt_clock_skew_seconds
            )
            return payload
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Token expired")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="Invalid token")

class AuthContext:
    def __init__(self, user_id: int, tenant_id: int, username: str, role: Role):
        self.user_id = user_id
        self.tenant_id = tenant_id
        self.username = username
        self.role = role

async def get_auth_context(
    authorization: Optional[str] = Header(None)
) -> AuthContext:
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing authorization header")

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        raise HTTPException(status_code=401, detail="Invalid authorization header format")

    token = parts[1]
    payload = AuthToken.verify(token)

    return AuthContext(
        user_id=payload['user_id'],
        tenant_id=payload['tenant_id'],
        username=payload['username'],
        role=Role(payload['role'])
    )

def require_role(required_roles: List[Role]):
    async def dependency(auth: AuthContext = Depends(get_auth_context)):
        if auth.role not in required_roles:
            logger.warning(f"Access denied for user {auth.username} with role {auth.role}")
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return auth
    return dependency

async def check_rate_limit(request: Request):
    client_id = request.client.host
    if not rate_limiter.is_allowed(client_id):
        logger.warning(f"Rate limit exceeded for {client_id}")
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

class LoginRequest(BaseModel):
    username: constr(min_length=1, max_length=100)
    password: constr(min_length=1, max_length=200)
    tenant_name: constr(min_length=1, max_length=100)

class CreateUserRequest(BaseModel):
    username: constr(min_length=3, max_length=100)
    password: constr(min_length=8, max_length=200)
    role: Role

    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain lowercase letter')
        if not re.search(r'[0-9]', v):
            raise ValueError('Password must contain digit')
        return v

class CreateAccountRequest(BaseModel):
    account_number: constr(min_length=1, max_length=50)
    account_name: constr(min_length=1, max_length=200)
    initial_balance: Decimal = Field(ge=0)

class TransferRequest(BaseModel):
    from_account_number: constr(min_length=1, max_length=50)
    to_account_number: constr(min_length=1, max_length=50)
    amount: Decimal = Field(gt=0)
    description: Optional[constr(max_length=500)] = None

class PaginationParams(BaseModel):
    page: int = Field(default=1, ge=1, le=1000)
    page_size: int = Field(default=50, ge=1, le=100)

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        return self.page_size

def audit_log(db, tenant_id: int, user_id: int, action: str, resource_type: str, resource_id: Optional[int], details: str):
    with db.get_cursor() as cursor:
        cursor.execute(
            'INSERT INTO audit_log (tenant_id, user_id, action, resource_type, resource_id, details) VALUES (?, ?, ?, ?, ?, ?)',
            (tenant_id, user_id, action, resource_type, resource_id, details)
        )
    logger.info(f"AUDIT: tenant={tenant_id} user={user_id} action={action} resource={resource_type}/{resource_id}")

@app.get('/health')
async def health():
    return {'status': 'healthy'}

@app.post('/api/v1/auth/login', dependencies=[Depends(check_rate_limit)])
async def login(request: LoginRequest):
    with db.get_cursor() as cursor:
        cursor.execute('SELECT id FROM tenants WHERE name = ?', (request.tenant_name,))
        tenant = cursor.fetchone()
        if not tenant:
            raise HTTPException(status_code=401, detail="Authentication failed")

        tenant_id = tenant['id']
        cursor.execute(
            'SELECT id, username, password_hash, role FROM users WHERE tenant_id = ? AND username = ?',
            (tenant_id, request.username)
        )
        user = cursor.fetchone()
        if not user:
            raise HTTPException(status_code=401, detail="Authentication failed")

        pw_hash = user['password_hash']
        if isinstance(pw_hash, str):
            pw_hash = pw_hash.encode('utf-8')
        if not bcrypt.checkpw(request.password.encode('utf-8'), pw_hash):
            raise HTTPException(status_code=401, detail="Authentication failed")

        token = AuthToken.create(user['id'], tenant_id, user['username'], user['role'])

        return {'access_token': token, 'token_type': 'bearer'}

@app.post('/api/v1/tenants', dependencies=[Depends(check_rate_limit)])
async def create_tenant(name: constr(min_length=1, max_length=100)):
    try:
        with db.get_cursor() as cursor:
            cursor.execute('INSERT INTO tenants (name) VALUES (?)', (name,))
            tenant_id = cursor.lastrowid
        return {'tenant_id': tenant_id, 'name': name}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Tenant already exists")

@app.post('/api/v1/users', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN]))])
async def create_user(request: CreateUserRequest, auth: AuthContext = Depends(get_auth_context)):
    password_hash = bcrypt.hashpw(request.password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    try:
        with db.get_cursor() as cursor:
            cursor.execute(
                'INSERT INTO users (tenant_id, username, password_hash, role) VALUES (?, ?, ?, ?)',
                (auth.tenant_id, request.username, password_hash, request.role.value)
            )
            user_id = cursor.lastrowid

        audit_log(db, auth.tenant_id, auth.user_id, 'CREATE', 'user', user_id, f'Created user {request.username} with role {request.role.value}')

        return {'user_id': user_id, 'username': request.username, 'role': request.role.value}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="User already exists")

@app.post('/api/v1/accounts', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT]))])
async def create_account(request: CreateAccountRequest, auth: AuthContext = Depends(get_auth_context)):
    try:
        balance_float = float(request.initial_balance)
    except (ValueError, InvalidOperation):
        raise HTTPException(status_code=400, detail="Invalid balance value")

    try:
        with db.get_cursor() as cursor:
            cursor.execute(
                'INSERT INTO accounts (tenant_id, account_number, account_name, balance) VALUES (?, ?, ?, ?)',
                (auth.tenant_id, request.account_number, request.account_name, balance_float)
            )
            account_id = cursor.lastrowid

            if balance_float > 0:
                cursor.execute(
                    'INSERT INTO transactions (tenant_id, to_account_id, amount, transaction_type, description, created_by) VALUES (?, ?, ?, ?, ?, ?)',
                    (auth.tenant_id, account_id, balance_float, 'deposit', 'Initial balance', auth.user_id)
                )

        audit_log(db, auth.tenant_id, auth.user_id, 'CREATE', 'account', account_id, f'Created account {request.account_number} with balance {balance_float}')

        return {'account_id': account_id, 'account_number': request.account_number, 'balance': str(request.initial_balance)}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Account already exists")

@app.delete('/api/v1/accounts/{account_number}', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT]))])
async def close_account(account_number: str, auth: AuthContext = Depends(get_auth_context)):
    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT id, balance, status FROM accounts WHERE tenant_id = ? AND account_number = ?',
            (auth.tenant_id, account_number)
        )
        account = cursor.fetchone()
        if not account:
            raise HTTPException(status_code=404, detail="Account not found")

        if account['status'] == 'closed':
            raise HTTPException(status_code=400, detail="Account already closed")

        if account['balance'] != 0:
            raise HTTPException(status_code=400, detail="Cannot close account with non-zero balance")

        cursor.execute(
            'UPDATE accounts SET status = ?, closed_at = CURRENT_TIMESTAMP WHERE id = ?',
            ('closed', account['id'])
        )

    audit_log(db, auth.tenant_id, auth.user_id, 'DELETE', 'account', account['id'], f'Closed account {account_number}')

    return {'message': 'Account closed successfully'}

@app.post('/api/v1/transfers', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT]))])
async def create_transfer(request: TransferRequest, auth: AuthContext = Depends(get_auth_context)):
    if request.from_account_number == request.to_account_number:
        raise HTTPException(status_code=400, detail="Cannot transfer to same account")

    try:
        amount_float = float(request.amount)
    except (ValueError, InvalidOperation):
        raise HTTPException(status_code=400, detail="Invalid amount value")

    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT id, balance, status FROM accounts WHERE tenant_id = ? AND account_number = ?',
            (auth.tenant_id, request.from_account_number)
        )
        from_account = cursor.fetchone()
        if not from_account:
            raise HTTPException(status_code=404, detail="Source account not found")
        if from_account['status'] != 'active':
            raise HTTPException(status_code=400, detail="Source account is not active")

        cursor.execute(
            'SELECT id, balance, status FROM accounts WHERE tenant_id = ? AND account_number = ?',
            (auth.tenant_id, request.to_account_number)
        )
        to_account = cursor.fetchone()
        if not to_account:
            raise HTTPException(status_code=404, detail="Destination account not found")
        if to_account['status'] != 'active':
            raise HTTPException(status_code=400, detail="Destination account is not active")

        if from_account['balance'] < amount_float:
            raise HTTPException(status_code=400, detail="Insufficient balance")

        new_from_balance = from_account['balance'] - amount_float
        new_to_balance = to_account['balance'] + amount_float

        cursor.execute('UPDATE accounts SET balance = ? WHERE id = ?', (new_from_balance, from_account['id']))
        cursor.execute('UPDATE accounts SET balance = ? WHERE id = ?', (new_to_balance, to_account['id']))

        cursor.execute(
            'INSERT INTO transactions (tenant_id, from_account_id, to_account_id, amount, transaction_type, description, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (auth.tenant_id, from_account['id'], to_account['id'], amount_float, 'transfer', request.description, auth.user_id)
        )
        transaction_id = cursor.lastrowid

    audit_log(db, auth.tenant_id, auth.user_id, 'CREATE', 'transaction', transaction_id, f'Transfer {amount_float} from {request.from_account_number} to {request.to_account_number}')

    return {'transaction_id': transaction_id, 'message': 'Transfer completed successfully'}

@app.get('/api/v1/accounts', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT, Role.VIEWER]))])
async def list_accounts(
    page: int = 1,
    page_size: int = 50,
    auth: AuthContext = Depends(get_auth_context)
):
    pagination = PaginationParams(page=page, page_size=page_size)

    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT id, account_number, account_name, balance, status, created_at FROM accounts WHERE tenant_id = ? ORDER BY id DESC LIMIT ? OFFSET ?',
            (auth.tenant_id, pagination.limit, pagination.offset)
        )
        accounts = [dict(row) for row in cursor.fetchall()]

        cursor.execute('SELECT COUNT(*) as total FROM accounts WHERE tenant_id = ?', (auth.tenant_id,))
        total = cursor.fetchone()['total']

    return {
        'accounts': accounts,
        'pagination': {
            'page': pagination.page,
            'page_size': pagination.page_size,
            'total': total
        }
    }

@app.get('/api/v1/accounts/{account_number}', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT, Role.VIEWER]))])
async def get_account(account_number: str, auth: AuthContext = Depends(get_auth_context)):
    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT id, account_number, account_name, balance, status, created_at, closed_at FROM accounts WHERE tenant_id = ? AND account_number = ?',
            (auth.tenant_id, account_number)
        )
        account = cursor.fetchone()
        if not account:
            raise HTTPException(status_code=404, detail="Account not found")

    return dict(account)

@app.get('/api/v1/accounts/{account_number}/transactions', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT, Role.VIEWER]))])
async def get_account_transactions(
    account_number: str,
    page: int = 1,
    page_size: int = 50,
    auth: AuthContext = Depends(get_auth_context)
):
    pagination = PaginationParams(page=page, page_size=page_size)

    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT id FROM accounts WHERE tenant_id = ? AND account_number = ?',
            (auth.tenant_id, account_number)
        )
        account = cursor.fetchone()
        if not account:
            raise HTTPException(status_code=404, detail="Account not found")

        account_id = account['id']
        cursor.execute(
            '''SELECT t.id, t.amount, t.transaction_type, t.description, t.created_at,
               from_acc.account_number as from_account, to_acc.account_number as to_account
               FROM transactions t
               LEFT JOIN accounts from_acc ON t.from_account_id = from_acc.id
               LEFT JOIN accounts to_acc ON t.to_account_id = to_acc.id
               WHERE t.tenant_id = ? AND (t.from_account_id = ? OR t.to_account_id = ?)
               ORDER BY t.id DESC LIMIT ? OFFSET ?''',
            (auth.tenant_id, account_id, account_id, pagination.limit, pagination.offset)
        )
        transactions = [dict(row) for row in cursor.fetchall()]

        cursor.execute(
            'SELECT COUNT(*) as total FROM transactions WHERE tenant_id = ? AND (from_account_id = ? OR to_account_id = ?)',
            (auth.tenant_id, account_id, account_id)
        )
        total = cursor.fetchone()['total']

    return {
        'transactions': transactions,
        'pagination': {
            'page': pagination.page,
            'page_size': pagination.page_size,
            'total': total
        }
    }

@app.get('/api/v1/reports/balance-sheet', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT, Role.VIEWER]))])
async def balance_sheet_report(auth: AuthContext = Depends(get_auth_context)):
    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT SUM(balance) as total_balance FROM accounts WHERE tenant_id = ? AND status = ?',
            (auth.tenant_id, 'active')
        )
        result = cursor.fetchone()
        total_balance = result['total_balance'] or 0

        cursor.execute(
            'SELECT account_number, account_name, balance FROM accounts WHERE tenant_id = ? AND status = ? ORDER BY balance DESC',
            (auth.tenant_id, 'active')
        )
        accounts = [dict(row) for row in cursor.fetchall()]

    return {
        'report_type': 'balance_sheet',
        'generated_at': datetime.utcnow().isoformat(),
        'total_balance': total_balance,
        'accounts': accounts
    }

@app.get('/api/v1/reports/income-statement', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT, Role.VIEWER]))])
async def income_statement_report(
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context)
):
    if start_date:
        try:
            datetime.fromisoformat(start_date)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid start_date format")

    if end_date:
        try:
            datetime.fromisoformat(end_date)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid end_date format")

    with db.get_cursor() as cursor:
        query = 'SELECT transaction_type, SUM(amount) as total FROM transactions WHERE tenant_id = ?'
        params = [auth.tenant_id]

        if start_date:
            query += ' AND created_at >= ?'
            params.append(start_date)
        if end_date:
            query += ' AND created_at <= ?'
            params.append(end_date)

        query += ' GROUP BY transaction_type'
        cursor.execute(query, params)
        results = [dict(row) for row in cursor.fetchall()]

    return {
        'report_type': 'income_statement',
        'generated_at': datetime.utcnow().isoformat(),
        'start_date': start_date,
        'end_date': end_date,
        'summary': results
    }

@app.get('/api/v1/reports/balance-sheet/export/csv', dependencies=[Depends(check_rate_limit), Depends(require_role([Role.ADMIN, Role.ACCOUNTANT]))])
async def export_balance_sheet_csv(auth: AuthContext = Depends(get_auth_context)):
    with db.get_cursor() as cursor:
        cursor.execute(
            'SELECT account_number, account_name, balance, status FROM accounts WHERE tenant_id = ? ORDER BY account_number',
            (auth.tenant_id,)
        )
        accounts = [dict(row) for row in cursor.fetchall()]

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=['account_number', 'account_name', 'balance', 'status'])
    writer.writeheader()
    writer.writerows(accounts)

    audit_log(db, auth.tenant_id, auth.user_id, 'EXPORT', 'report', None, 'Exported balance sheet to CSV')

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type='text/csv',
        headers={'Content-Disposition': f'attachment; filename=balance_sheet_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.csv'}
    )

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {type(exc).__name__} - {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )

if __name__ == '__main__':
    import uvicorn
    host = os.environ.get('APP_HOST', '127.0.0.1')
    port = int(os.environ.get('APP_PORT', '8000'))

    if host == '0.0.0.0':
        logger.warning('Application binding to 0.0.0.0 - ensure firewall and network controls are configured')

    uvicorn.run(app, host=host, port=port, log_level='info')
