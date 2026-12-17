"""Restricted WHMCS bridge. Credentials never authenticate as panel administrators.

Each service owns one dedicated panel identity. Existing accounts require an
explicit, server-side allowlist before ownership can be transferred. All SSO
tickets are opaque, hashed at rest, short-lived, and consumed atomically.
"""
import hashlib
import ipaddress
import json
import re
import secrets
import sys
import time
from urllib.parse import urlparse

from .db import connect, create_job
from .security import create_jwt, hash_password

PREFIX = '/api/integrations/whmcs/v1'
SCHEMA = [
    '''CREATE TABLE IF NOT EXISTS whmcs_integrations (
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
        public_url TEXT NOT NULL, allowed_ips_json TEXT NOT NULL,
        trusted_proxies_json TEXT NOT NULL DEFAULT '[]',
        assignable_accounts_json TEXT NOT NULL DEFAULT '[]',
        enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP)''',
    '''CREATE TABLE IF NOT EXISTS whmcs_services (
        id INTEGER PRIMARY KEY, integration_id INTEGER NOT NULL REFERENCES whmcs_integrations(id),
        service_id INTEGER NOT NULL, client_id INTEGER NOT NULL,
        account_id INTEGER NOT NULL UNIQUE REFERENCES hosting_accounts(id),
        user_id INTEGER NOT NULL UNIQUE REFERENCES users(id), domain TEXT NOT NULL,
        original_user_id INTEGER, state TEXT NOT NULL DEFAULT 'active', revoked_before INTEGER NOT NULL DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(integration_id, service_id))''',
    '''CREATE TABLE IF NOT EXISTS whmcs_sso_tickets (
        token_hash TEXT PRIMARY KEY, binding_id INTEGER NOT NULL REFERENCES whmcs_services(id),
        expires_at INTEGER NOT NULL, used_at INTEGER,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)''',
    '''CREATE TABLE IF NOT EXISTS whmcs_events (
        id INTEGER PRIMARY KEY, integration_id INTEGER, service_id INTEGER,
        action TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)''',
]


def ensure_schema(conn):
    for statement in SCHEMA:
        conn.execute(statement)


def application():
    # Production runs `python -m mangopanel.app`; importing .app again would
    # create a second ApiError class and bypass the handler's error mapping.
    main = sys.modules.get('__main__')
    if getattr(getattr(main,'__spec__',None),'name',None) == 'mangopanel.app':
        return main
    from . import app
    return app


def fail(status, message):
    raise application().ApiError(status, message)


def positive(value):
    if isinstance(value, bool) or not re.fullmatch(r'[1-9][0-9]{0,9}', str(value)):
        fail(400, 'invalid_numeric_identifier')
    return int(value)


def domain_name(value):
    value = str(value or '').strip().lower().rstrip('.')
    if len(value) > 253 or len(value.split('.')) < 2 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value.split('.')):
        fail(400, 'invalid_domain')
    return value


def event(conn, integration_id, service_id, action, detail=None):
    conn.execute('INSERT INTO whmcs_events(integration_id,service_id,action,detail_json) VALUES(?,?,?,?)',
                 (integration_id, service_id, action, json.dumps(detail or {})))


def authenticated_integration(conn, handler):
    auth = handler.headers.get('Authorization', '')
    if not auth.startswith('Bearer mp_whmcs_') or len(auth) > 160:
        fail(401, 'invalid_integration_credential')
    digest = hashlib.sha256(auth[7:].encode()).hexdigest()
    integration = conn.execute('SELECT * FROM whmcs_integrations WHERE token_hash=? AND enabled=1', (digest,)).fetchone()
    if not integration:
        fail(401, 'invalid_integration_credential')
    # Only the configured immediate proxy may attest to the last XFF hop.
    # Never accept CF-Connecting-IP/X-Real-IP supplied by an untrusted peer.
    peer = handler.client_address[0]
    if peer in json.loads(integration['trusted_proxies_json']):
        forwarded = handler.headers.get('X-Forwarded-For', '').split(',')[-1].strip()
        if forwarded:
            peer = forwarded
    try:
        ip = ipaddress.ip_address(peer)
        allowed = any(ip in ipaddress.ip_network(net, strict=False) for net in json.loads(integration['allowed_ips_json']))
    except ValueError:
        allowed = False
    if not allowed:
        fail(403, 'integration_source_not_allowed')
    return integration


def guard_identity(conn, user_id, account_id=None):
    """Applies to every auth mechanism, including file/database tool launches.

    Fail closed if an administrator later changes ownership, adds another
    account, disables the integration, or suspends/terminates the service.
    """
    binding = conn.execute('''SELECT s.*,i.enabled FROM whmcs_services s
        JOIN whmcs_integrations i ON i.id=s.integration_id WHERE s.user_id=?''', (user_id,)).fetchone()
    if not binding:
        return None
    accounts = conn.execute('SELECT id,status FROM hosting_accounts WHERE user_id=?', (user_id,)).fetchall()
    if (not binding['enabled'] or binding['state'] != 'active' or len(accounts) != 1
            or accounts[0]['id'] != binding['account_id'] or accounts[0]['status'] != 'active'
            or (account_id is not None and int(account_id) != binding['account_id'])):
        fail(403, 'whmcs_service_access_denied')
    user = conn.execute('SELECT status FROM users WHERE id=?', (user_id,)).fetchone()
    if not user or user['status'] != 'active':
        fail(403, 'whmcs_service_access_denied')
    plan = conn.execute('SELECT p.* FROM plans p JOIN hosting_accounts a ON a.plan_id=p.id WHERE a.id=?',(binding['account_id'],)).fetchone()
    if not plan or ('is_reseller' in plan.keys() and plan['is_reseller']):
        fail(403,'whmcs_service_access_denied')
    return binding


def validate_payload(conn, payload):
    if payload.get('actor_type') != 'user':
        return payload
    binding = guard_identity(conn,payload.get('sub'),payload.get('account_id'))
    if binding:
        if payload.get('purpose') == 'access':
            if not conn.execute("SELECT 1 FROM sessions WHERE actor_type='user' AND actor_id=? AND token_id=? AND expires_at>? AND revoked_at IS NULL",
                                (binding['user_id'],payload.get('jti'),int(time.time()))).fetchone():
                fail(401,'expired_auth_session')
        elif payload.get('purpose') == 'tool_launch' and int(payload.get('iat',0)) <= binding['revoked_before']:
            fail(401,'expired_tool_session')
    return payload


def binding_for(conn, integration, service_id, client_id):
    row = conn.execute('SELECT * FROM whmcs_services WHERE integration_id=? AND service_id=?', (integration['id'], service_id)).fetchone()
    if not row:
        fail(404, 'service_not_linked')
    if row['client_id'] != client_id:
        fail(403, 'service_client_mismatch')
    return row


def service_payload(conn, binding):
    account = conn.execute('''SELECT a.id,a.username,a.status,a.storage_used_mb,a.inodes_used,
        p.id AS plan_id,p.name AS plan_name,p.storage_mb,p.inode_limit
        FROM hosting_accounts a JOIN plans p ON p.id=a.plan_id WHERE a.id=?''', (binding['account_id'],)).fetchone()
    if not account:
        fail(409, 'linked_account_missing')
    counts = {name: conn.execute('SELECT COUNT(*) FROM '+table+' WHERE account_id=?', (account['id'],)).fetchone()[0]
              for name,table in [('websites','websites'),('mailboxes','mailboxes'),('databases','databases')]}
    job = conn.execute("SELECT id,type,status FROM jobs WHERE target_type='hosting_account' AND target_id=? ORDER BY id DESC LIMIT 1", (account['id'],)).fetchone()
    return {'service_id': binding['service_id'], 'client_id': binding['client_id'], 'domain': binding['domain'],
            'binding_state': binding['state'], 'account': dict(account), 'counts': counts,
            'job': dict(job) if job else None}


def isolated_user(conn, integration_id, service_id, name, email='', company=''):
    # Never attach a WHMCS service to a matching email / preexisting panel user.
    billing_email = str(email or '').strip().lower()[:254]
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',billing_email): fail(400,'invalid_customer_email')
    email = billing_email
    if conn.execute('SELECT 1 FROM users WHERE LOWER(email)=LOWER(?)',(email,)).fetchone():
        email = f'whmcs-{integration_id}-{service_id}-{secrets.token_hex(6)}@services.invalid'
    user_id = conn.execute('INSERT INTO users(email,password_hash,full_name,status) VALUES(?,?,?,?)',
                        (email, hash_password(secrets.token_urlsafe(48)), str(name or 'Hosting customer')[:160], 'active')).lastrowid
    conn.execute('INSERT INTO user_profiles(user_id,billing_email,company_name) VALUES(?,?,?)',(user_id,billing_email,str(company or '')[:160]))
    return user_id


def revoke(conn, binding):
    conn.execute('DELETE FROM sessions WHERE actor_type=? AND actor_id=?', ('user', binding['user_id']))
    conn.execute('DELETE FROM api_tokens WHERE account_id=?', (binding['account_id'],))
    conn.execute('DELETE FROM whmcs_sso_tickets WHERE binding_id=?', (binding['id'],))
    conn.execute('UPDATE whmcs_services SET revoked_before=? WHERE id=?',(int(time.time()),binding['id']))


def create_service(conn, cfg, integration, service_id, body, assign=False):
    client_id = positive(body.get('client_id'))
    domain = domain_name(body.get('domain'))
    existing = conn.execute('SELECT * FROM whmcs_services WHERE integration_id=? AND service_id=?', (integration['id'], service_id)).fetchone()
    if existing:
        if existing['state'] == 'terminated':
            fail(409,'service_terminated')
        if existing['client_id'] != client_id or existing['domain'] != domain or (assign and existing['account_id'] != positive(body.get('account_id'))):
            fail(409, 'service_mapping_conflict')
        return service_payload(conn, existing)
    original_owner = None
    if assign:
        account_id = positive(body.get('account_id'))
        if account_id not in json.loads(integration['assignable_accounts_json']):
            fail(403, 'account_not_approved_for_assignment')
        account = conn.execute('SELECT * FROM hosting_accounts WHERE id=? AND status=?', (account_id,'active')).fetchone()
        if not account or conn.execute('SELECT 1 FROM whmcs_services WHERE account_id=?', (account_id,)).fetchone():
            fail(409, 'account_not_assignable')
        plan = conn.execute('SELECT * FROM plans WHERE id=?',(account['plan_id'],)).fetchone()
        if not plan or ('is_reseller' in plan.keys() and plan['is_reseller']):
            fail(400,'invalid_shared_hosting_plan')
        if not conn.execute('SELECT 1 FROM websites WHERE account_id=? AND domain=?', (account_id,domain)).fetchone():
            fail(409, 'account_domain_mismatch')
        if conn.execute('SELECT 1 FROM collaborators WHERE hosting_account_id=? AND status=?', (account_id,'active')).fetchone():
            fail(409, 'review_existing_account_collaborators_first')
        original_owner = account['user_id']
        # Explicitly approved account assignment may retain an already isolated
        # owner only when their contact matches the WHMCS service customer.
        owner = conn.execute('SELECT * FROM users WHERE id=?',(original_owner,)).fetchone()
        owner_count = conn.execute('SELECT COUNT(*) FROM hosting_accounts WHERE user_id=?',(original_owner,)).fetchone()[0]
        if (owner_count == 1 and owner['email'].lower() == str(body.get('email','')).strip().lower()
                and not conn.execute('SELECT 1 FROM whmcs_services WHERE user_id=?',(original_owner,)).fetchone()):
            user_id = original_owner
        else:
            user_id = isolated_user(conn, integration['id'], service_id, body.get('name'),body.get('email'),body.get('company'))
        conn.execute('UPDATE hosting_accounts SET user_id=? WHERE id=?', (user_id,account_id))
        for table in ('websites','databases'):
            conn.execute('UPDATE '+table+' SET created_by_user_id=? WHERE account_id=?', (user_id,account_id))
        # Existing account API tokens must not survive the ownership transfer.
        conn.execute('DELETE FROM api_tokens WHERE account_id=?', (account_id,))
        allowlist = [x for x in json.loads(integration['assignable_accounts_json']) if x != account_id]
        conn.execute('UPDATE whmcs_integrations SET assignable_accounts_json=? WHERE id=?', (json.dumps(allowlist),integration['id']))
    else:
        plan_id = positive(body.get('plan_id'))
        node_id = positive(body.get('node_id'))
        plan = conn.execute('SELECT * FROM plans WHERE id=?', (plan_id,)).fetchone()
        if not plan or ('is_reseller' in plan.keys() and plan['is_reseller']):
            fail(400, 'invalid_shared_hosting_plan')
        if not conn.execute('SELECT 1 FROM nodes WHERE id=?', (node_id,)).fetchone():
            fail(400, 'invalid_node')
        if conn.execute('SELECT 1 FROM websites WHERE domain=?', (domain,)).fetchone() or conn.execute('SELECT 1 FROM domains WHERE name=?', (domain,)).fetchone():
            fail(409, 'domain_already_hosted')
        user_id = isolated_user(conn, integration['id'], service_id, body.get('name'),body.get('email'),body.get('company'))
        username = f'u{user_id:06d}'
        base = str(cfg.account_root / username)
        account_id = conn.execute('''INSERT INTO hosting_accounts(user_id,plan_id,node_id,username,base_path,status,
            opcache_enabled,object_cache_enabled,reverse_proxy_cache_enabled,litespeed_cache_enabled,cloudflare_cache_enabled)
            VALUES(?,?,?,?,?,'provisioning',1,0,0,1,1)''', (user_id,plan_id,node_id,username,base)).lastrowid
        website_id = conn.execute('''INSERT INTO websites(account_id,domain,document_root,php_version,ssl_status,status,created_by_user_id)
            VALUES(?,?,?,'8.3','missing','active',?)''', (account_id,domain,base+'/domains/'+domain+'/public_html',user_id)).lastrowid
        # Keep external DNS intact. Panel managed DNS can be set up explicitly later.
        conn.execute("INSERT INTO domains(account_id,name,kind,status,linked_website_id) VALUES(?,?,'external','active',?)", (account_id,domain,website_id))
        create_job(conn,'provision_hosting_account','hosting_account',account_id,{'whmcs_service_id':service_id})
    binding_id = conn.execute('''INSERT INTO whmcs_services(integration_id,service_id,client_id,account_id,user_id,domain,original_user_id)
        VALUES(?,?,?,?,?,?,?)''', (integration['id'],service_id,client_id,account_id,user_id,domain,original_owner)).lastrowid
    event(conn,integration['id'],service_id,'assign' if assign else 'create',{'account_id':account_id,'original_user_id':original_owner})
    binding = conn.execute('SELECT * FROM whmcs_services WHERE id=?', (binding_id,)).fetchone()
    return service_payload(conn,binding)


def issue_sso(conn, integration, binding, destination='dashboard'):
    guard_identity(conn,binding['user_id'],binding['account_id'])
    token = 'mpw_sso_' + secrets.token_urlsafe(32)
    conn.execute('DELETE FROM whmcs_sso_tickets WHERE expires_at<? OR (binding_id=? AND used_at IS NULL)', (int(time.time())-300,binding['id']))
    conn.execute('INSERT INTO whmcs_sso_tickets(token_hash,binding_id,expires_at) VALUES(?,?,?)',
                 (hashlib.sha256(token.encode()).hexdigest(),binding['id'],int(time.time())+60))
    event(conn,integration['id'],binding['service_id'],'sso_issue')
    if destination not in ('dashboard','files','email','domains','databases','backups','cron-jobs','analytics'):
        fail(400,'invalid_sso_destination')
    return {'redirect_url': integration['public_url'].rstrip('/')+'/client/'+destination+'#mp_impersonation_token='+token, 'expires_in':60}


def exchange_sso(handler, token):
    CONFIG = application().CONFIG
    auth_cookie_headers = application().auth_cookie_headers
    if not re.fullmatch(r'mpw_sso_[A-Za-z0-9_-]{43}', token):
        fail(401,'invalid_sso_ticket')
    now = int(time.time())
    with connect(CONFIG.db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = conn.execute('''SELECT t.binding_id FROM whmcs_sso_tickets t
            WHERE t.token_hash=? AND t.used_at IS NULL AND t.expires_at>?''', (digest,now)).fetchone()
        if not row:
            fail(401,'sso_ticket_expired_or_used')
        binding = conn.execute('SELECT * FROM whmcs_services WHERE id=?', (row['binding_id'],)).fetchone()
        guard_identity(conn,binding['user_id'],binding['account_id'])
        conn.execute('UPDATE whmcs_sso_tickets SET used_at=? WHERE token_hash=? AND used_at IS NULL', (now,digest))
        token_id = secrets.token_urlsafe(24)
        ttl = min(CONFIG.token_ttl_seconds,3600)
        access_token = create_jwt({'sub':binding['user_id'],'actor_type':'user','purpose':'access','jti':token_id},CONFIG.jwt_secret,ttl)
        conn.execute('INSERT INTO sessions(actor_type,actor_id,token_id,expires_at) VALUES(?,?,?,?)', ('user',binding['user_id'],token_id,now+ttl))
        event(conn,binding['integration_id'],binding['service_id'],'sso_exchange')
        # Commit token consumption before returning credentials to the browser.
        conn.commit()
    handler.send_response(200)
    handler.send_header('Content-Type','application/json; charset=utf-8')
    handler.send_header('Cache-Control','no-store')
    handler.send_header('Referrer-Policy','no-referrer')
    for cookie in auth_cookie_headers(access_token,handler.headers.get('Host',''),is_https=handler.is_https):
        handler.send_header('Set-Cookie',cookie)
    handler.end_headers()
    handler.wfile.write(json.dumps({'access_token':access_token,'expires_in':ttl}).encode())


def route(handler, method, path, query):
    CONFIG = application().CONFIG
    with connect(CONFIG.db_path) as conn:
        integration = authenticated_integration(conn,handler)
        if method not in ('GET','POST'):
            fail(405,'method_not_allowed')
        body = {}
        if method == 'POST':
            try: length = int(handler.headers.get('Content-Length','0'))
            except (ValueError,TypeError): fail(400,'invalid_content_length')
            if length < 0 or length > 16384:
                fail(413,'request_too_large')
            body = handler.read_json()
            if not isinstance(body,dict): fail(400,'invalid_request')
        # Serialize idempotent provisioning/binding/lifecycle operations.
        conn.execute('BEGIN IMMEDIATE')
        suffix = path[len(PREFIX):].rstrip('/')
        if suffix == '/health' and method == 'GET':
            payload = {'ok':True,'api_version':1,'name':integration['name']}
        elif suffix == '/plans' and method == 'GET':
            payload = {'plans':[dict(r) for r in conn.execute('SELECT id,name,storage_mb,memory_mb,max_websites FROM plans ORDER BY id')]}
        elif suffix == '/nodes' and method == 'GET':
            payload = {'nodes':[dict(r) for r in conn.execute('SELECT id,name,hostname FROM nodes ORDER BY id')]}
        elif suffix == '/accounts' and method == 'GET':
            payload = {'services':[service_payload(conn,r) for r in conn.execute('SELECT * FROM whmcs_services WHERE integration_id=? ORDER BY service_id',(integration['id'],)).fetchall()]}
        elif suffix == '/assignable-accounts' and method == 'GET':
            payload = {'accounts':[]}
            for account_id in json.loads(integration['assignable_accounts_json']):
                r = conn.execute('SELECT id,username,status FROM hosting_accounts WHERE id=?',(account_id,)).fetchone()
                if r:
                    item = dict(r)
                    item['domains'] = [w[0] for w in conn.execute('SELECT domain FROM websites WHERE account_id=?',(account_id,))]
                    payload['accounts'].append(item)
        else:
            match = re.fullmatch(r'/services/([1-9][0-9]{0,9})(?:/(create|bind|sso|suspend|unsuspend|change-package|terminate))?',suffix)
            if not match: fail(404,'unknown_integration_route')
            service_id, action = int(match[1]),match[2]
            if method == 'POST' and action in ('create','bind'):
                payload = create_service(conn,CONFIG,integration,service_id,body,assign=action=='bind')
            else:
                client_id = positive(body.get('client_id') if method == 'POST' else query.get('client_id',[''])[0])
                binding = binding_for(conn,integration,service_id,client_id)
                if method == 'GET' and action is None:
                    payload = service_payload(conn,binding)
                elif method == 'POST' and action == 'sso':
                    payload = issue_sso(conn,integration,binding,str(body.get('destination','dashboard')))
                elif method == 'POST' and action in ('suspend','unsuspend','terminate','change-package'):
                    if binding['state'] == 'terminated': fail(409,'service_terminated')
                    if action == 'change-package':
                        plan_id = positive(body.get('plan_id'))
                        plan = conn.execute('SELECT * FROM plans WHERE id=?',(plan_id,)).fetchone()
                        if not plan or ('is_reseller' in plan.keys() and plan['is_reseller']): fail(400,'invalid_shared_hosting_plan')
                        conn.execute('UPDATE hosting_accounts SET plan_id=? WHERE id=?',(plan_id,binding['account_id']))
                        job_type = 'provision_hosting_account'
                    else:
                        state = {'suspend':'suspended','unsuspend':'active','terminate':'terminated'}[action]
                        conn.execute('UPDATE whmcs_services SET state=? WHERE id=?',(state,binding['id']))
                        revoke(conn,binding)
                        if action in ('suspend','terminate'):
                            account_status = 'suspended' if action=='suspend' else 'hard_suspended'
                            conn.execute('UPDATE hosting_accounts SET status=? WHERE id=?',(account_status,binding['account_id']))
                        job_type = {'suspend':'suspend_account','unsuspend':'unsuspend_account','terminate':'hard_suspend_account'}[action]
                    job_id = create_job(conn,job_type,'hosting_account',binding['account_id'],{'whmcs_service_id':service_id})
                    event(conn,integration['id'],service_id,action,{'job_id':job_id})
                    payload = {'ok':True,'job_id':job_id,'data_retained':True}
                else: fail(405,'method_not_allowed')
        conn.commit()
    return handler.json_response(payload)
