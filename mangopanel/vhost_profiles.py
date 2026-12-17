"""Root-managed PHP profiles, separate from account-writable runtime files."""
import json
import re
from pathlib import Path

from .config import CONFIG


def apply_vhost_profile(account, website, rendered, profile_root=None):
    root = Path(profile_root) if profile_root is not None else Path(CONFIG.data_dir) / 'vhost-php-profiles'
    username, domain = account['username'], website['domain']
    if any('/' in value or '\\' in value or value in ('.', '..') for value in (username, domain)):
        raise ValueError('invalid_vhost_profile_path')
    profile = root / username / (domain + '.json')
    if not profile.is_file():
        return rendered
    data = json.loads(profile.read_text())
    # Fail closed on PHP-version changes until the operator updates the wrapper.
    if str(website['php_version']) != str(data['php_version']):
        raise ValueError('vhost_profile_php_version_mismatch')
    main_name = 'lsphp_' + domain.replace('.', '_').replace('-', '_')
    match = re.search(r'extprocessor ' + re.escape(main_name) + r' \{.*?\n\}', rendered, re.S)
    if not match:
        raise ValueError('vhost_profile_main_pool_missing')
    original = match.group()
    binary = re.search(r'^  path\s+(\S+)', original, re.M).group(1)
    wrapper = data['public_wrapper']
    if not re.fullmatch(r'/home/' + re.escape(username) + r'/\.runtime/stack/[A-Za-z0-9_.-]+', wrapper):
        raise ValueError('invalid_vhost_profile_wrapper')
    def pool(name, children, connections, priority, command, backlog):
        for value in (children, connections):
            if not isinstance(value, int) or not 1 <= value <= 128:
                raise ValueError('invalid_vhost_profile_capacity')
        block = original.replace(main_name, name)
        for key, value in [('maxConns', connections), ('priority', priority), ('path', command), ('backlog', backlog)]:
            block, count = re.subn(r'(^  '+key+r'\s+)\S+', lambda m: m[1] + str(value), block, flags=re.M)
            if count != 1: raise ValueError('vhost_profile_field_missing: ' + key)
        return re.sub(r'PHP_LSAPI_CHILDREN=\d+', 'PHP_LSAPI_CHILDREN=' + str(children), block)
    admin_name = data.get('admin_pool_name', 'lsphp_editorial_admin')
    if not re.fullmatch('[a-zA-Z0-9_]+', admin_name):
        raise ValueError('invalid_vhost_profile_admin_name')
    public = pool(main_name, data['public_children'], data['public_connections'], 10, wrapper, 100)
    admin = pool(admin_name, data['admin_children'], data['admin_connections'], 0, binary, 100)
    result = rendered.replace(original, public + '\n\n' + admin, 1)
    suffix = data.get('admin_suffix', 'editorial_admin')
    if not re.fullmatch('[a-zA-Z0-9_]+', suffix): raise ValueError('invalid_vhost_profile_handler')
    handler = '  add                     lsapi:' + main_name + ' php'
    if result.count(handler) != 1: raise ValueError('vhost_profile_handler_missing')
    result = result.replace(handler, handler + '\n  add                     lsapi:' + admin_name + ' ' + suffix, 1)
    rules = ('\n  # Isolate editorial/login PHP from public rendering.\n'
             '  RewriteRule ^/?wp-admin/$ /wp-admin/index.php [H=application/x-httpd-' + suffix + ',L]\n'
             '  RewriteRule ^/?(?:wp-login[.]php|wp-admin/.*[.]php)$ - [H=application/x-httpd-' + suffix + ']')
    result, count = re.subn(r'(autoLoadHtaccess\s+1)', lambda m: m[1]+rules, result, count=1)
    if count != 1: raise ValueError('vhost_profile_rewrite_missing')
    result, count = re.subn(r'(opcache\.revalidate_freq\s+)"\d+"', r'\g<1>"2"', result)
    if count != 1: raise ValueError('vhost_profile_opcache_missing')
    return result


def apply_service_profile(account, rendered, profile_root=None):
    root = Path(profile_root) if profile_root is not None else Path(CONFIG.data_dir) / 'account-service-profiles'
    username = account['username']
    if not re.fullmatch('[A-Za-z0-9_-]+', username): raise ValueError('invalid_service_profile_account')
    profile = root / (username + '.json')
    if not profile.is_file(): return rendered
    data = json.loads(profile.read_text())
    memory, maximum = data['redis_memory_mb'], data['redis_maxmemory_mb']
    if not all(isinstance(v, int) for v in (memory, maximum)) or not 128 <= maximum <= 8192 or not maximum + 128 <= memory <= 10240:
        raise ValueError('invalid_service_profile_redis_memory')
    match = re.search(r'^  redis:\n.*?(?=\n  [a-zA-Z][a-zA-Z0-9_-]*:|\Z)', rendered, re.M | re.S)
    if not match: raise ValueError('service_profile_redis_missing')
    block = match.group()
    block, count = re.subn(r'(mem_limit:\s*)\S+', lambda m: m[1]+str(memory)+'m', block)
    if count != 1: raise ValueError('service_profile_redis_limit_missing')
    block, count = re.subn(r'("--maxmemory",\s*")[^"]+', lambda m: m[1]+str(maximum)+'mb', block)
    if count != 1: raise ValueError('service_profile_redis_command_missing')
    return rendered.replace(match.group(), block, 1)
