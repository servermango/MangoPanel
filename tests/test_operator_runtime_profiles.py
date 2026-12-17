import json
import sqlite3
from unittest.mock import patch

import tempfile
import unittest
from pathlib import Path

from mangopanel.agent import Agent
from mangopanel.config import load_config
from mangopanel.vhost_profiles import apply_service_profile, apply_vhost_profile


VHOST = '''rewrite {
  autoLoadHtaccess 1
  RewriteRule ^/wp-json/ - [E=cache-control:no-cache]
}
extprocessor lsphp_example_net {
  address uds:///tmp/lsphp_example_net.sock
  maxConns 96
  env PHP_LSAPI_CHILDREN=96
  path /usr/local/lsws/lsphp83/bin/lsphp
  backlog 100
  priority 0
}
scripthandler {
  add                     lsapi:lsphp_example_net php
}
phpIniOverride {
  php_admin_value opcache.revalidate_freq "0"
}
'''


def test_php_profile_isolates_admin_and_preserves_private_rules(tmp_path):
    profile = dict(php_version='8.3', public_children=32, public_connections=4,
                   admin_children=8, admin_connections=4,
                   public_wrapper='/home/u1/.runtime/stack/frontend.sh')
    (tmp_path / 'u1').mkdir()
    (tmp_path / 'u1/example.net.json').write_text(json.dumps(profile))
    account = {'username': 'u1'}
    site = {'domain': 'example.net', 'php_version': '8.3'}
    result = apply_vhost_profile(account, site, VHOST, tmp_path)
    assert 'PHP_LSAPI_CHILDREN=32' in result
    assert 'PHP_LSAPI_CHILDREN=8' in result
    assert 'application/x-httpd-editorial_admin' in result
    assert 'lsapi:lsphp_editorial_admin editorial_admin' in result
    assert 'RewriteRule ^/wp-json/ - [E=cache-control:no-cache]' in result
    assert apply_vhost_profile({'username': 'other'}, site, VHOST, tmp_path) == VHOST
    with unittest.TestCase().assertRaisesRegex(ValueError, 'php_version_mismatch'):
        apply_vhost_profile(account, dict(site, php_version='8.4'), VHOST, tmp_path)


def test_service_profile_only_changes_redis_and_checks_headroom(tmp_path):
    compose = '''services:
  redis:
    mem_limit: 512m
    command: ["redis-server", "--maxmemory", "450mb", "--maxmemory-policy", "allkeys-lru"]
  web:
    mem_limit: 512m
'''
    profile = tmp_path / 'u1.json'
    profile.write_text(json.dumps(dict(redis_memory_mb=1536, redis_maxmemory_mb=1280)))
    result = apply_service_profile({'username': 'u1'}, compose, tmp_path)
    assert 'mem_limit: 1536m' in result
    assert '"1280mb"' in result
    assert '"allkeys-lru"' in result
    assert result.endswith('  web:\n    mem_limit: 512m\n')
    assert apply_service_profile({'username': 'other'}, compose, tmp_path) == compose
    profile.write_text(json.dumps(dict(redis_memory_mb=512, redis_maxmemory_mb=1280)))
    with unittest.TestCase().assertRaisesRegex(ValueError, 'redis_memory'):
        apply_service_profile({'username': 'u1'}, compose, tmp_path)


def test_startup_never_resurrects_inactive_account():
    for status in ['hard_suspended', 'suspended', 'stopped', 'deleted', 'migrated']:
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        conn.execute('CREATE TABLE hosting_accounts(id INTEGER, status TEXT)')
        conn.execute('INSERT INTO hosting_accounts VALUES(1,?)', (status,))
        agent = Agent(load_config())
        with patch.object(agent, 'provision_hosting_account') as provision, patch('mangopanel.agent.subprocess.run') as run:
            assert agent.reconcile_all_account_stacks(conn) == []
        provision.assert_not_called()
        run.assert_not_called()

def test_startup_does_not_recreate_migrated_site_aliases():
    conn = sqlite3.connect(':memory:')
    conn.row_factory = sqlite3.Row
    conn.execute('CREATE TABLE hosting_accounts(id INTEGER,status TEXT)')
    conn.execute("INSERT INTO hosting_accounts VALUES(1,'active')")
    conn.execute('CREATE TABLE websites(account_id INTEGER,domain TEXT,status TEXT)')
    conn.execute("INSERT INTO websites VALUES(1,'moved.example','migrated')")
    agent = Agent(load_config())
    with patch.object(agent, 'provision_hosting_account') as provision, patch('mangopanel.agent.subprocess.run') as run:
        assert agent.reconcile_all_account_stacks(conn) == []
    provision.assert_not_called()
    run.assert_not_called()


def load_tests(loader, tests, pattern):
    suite = unittest.TestSuite()
    for function in [test_php_profile_isolates_admin_and_preserves_private_rules, test_service_profile_only_changes_redis_and_checks_headroom]:
        def run(function=function):
            with tempfile.TemporaryDirectory() as root:
                function(Path(root))
        suite.addTest(unittest.FunctionTestCase(run, description=function.__name__))
    suite.addTest(unittest.FunctionTestCase(test_startup_never_resurrects_inactive_account))
    suite.addTest(unittest.FunctionTestCase(test_startup_does_not_recreate_migrated_site_aliases))
    return suite
