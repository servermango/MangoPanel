import re
import shlex
import unittest

from mangopanel.stack import render_account_modsecurity_rules, render_ols_vhconf


class TestOlsFragmentCache(unittest.TestCase):
    def setUp(self):
        self.config = render_ols_vhconf(
            {"username": "u000001", "base_path": "/tmp/u000001"},
            {"domain": "example.com", "document_root": "/tmp/u000001/site"},
        )
        self.rules = []
        conditions = []
        for line in self.config.splitlines():
            words = shlex.split(line, comments=True, posix=False)
            if words and words[0] == "RewriteCond":
                conditions.append(words[1:])
            elif words and words[0] == "RewriteRule":
                if "cache-control" in line:
                    self.rules.append((conditions, line))
                conditions = []

    def public_rules(self, **overrides):
        request = {"REQUEST_METHOD": "GET", "HTTP:Cookie": "", "HTTP:Authorization": "",
                   "QUERY_STRING": "ajax-request=jnews&action=jnews_newsfeed_load"}
        request.update(overrides)
        matched = []
        for conditions, rule in self.rules:
            if "public" not in rule:
                continue
            for variable, pattern, *flags in conditions:
                negate = pattern.startswith("!")
                regex = pattern[1:] if negate else pattern
                found = bool(re.search(regex, request.get(variable[2:-1], ""), re.I if "[NC]" in flags else 0))
                if found == negate:
                    break
            else:
                matched.append(rule)
        return matched

    def test_anonymous_whitelisted_fragments(self):
        for action in ("newsfeed_load", "mega_category_1", "mega_category_2"):
            self.assertEqual(len(self.public_rules(QUERY_STRING=f"ajax-request=jnews&action=jnews_{action}")), 1)
        self.assertEqual(len(self.public_rules(QUERY_STRING="ajax-request=jnews&action=jnews_ajax_live_search&s=hello")), 1)

    def test_sessions_authorization_and_post_bypass(self):
        for cookie in ("wordpress_logged_in_abc=1", "wordpress_sec_abc=1", "wp-postpass_abc=1",
                       "PHPSESSID=1", "woocommerce_items_in_cart=1", "woocommerce_cart_hash=1",
                       "wp_woocommerce_session_abc=1"):
            self.assertEqual(self.public_rules(**{"HTTP:Cookie": cookie}), [])
        self.assertEqual(self.public_rules(**{"HTTP:Authorization": "Bearer example"}), [])
        self.assertEqual(self.public_rules(REQUEST_METHOD="POST"), [])

    def test_non_whitelisted_or_nonce_queries_bypass(self):
        for query in ("ajax-request=jnews&action=jnews_newsfeed_load&nonce=secret",
                      "ajax-request=jnews&action=jnews_ajax_live_search&s=hello&user=1",
                      "ajax-request=jnews&action=jnews_submit_comment", "s=hello"):
            self.assertEqual(self.public_rules(QUERY_STRING=query), [])

    def test_comma_is_inside_quoted_environment_value(self):
        public = [rule for _, rule in self.rules if "public" in rule]
        self.assertEqual(len(public), 2)
        for rule in public:
            self.assertRegex(rule, r'\[E="cache-control:public,max-age=(?:60|30)"\]$')

    def test_admin_api_login_exclusion_matches_actual_urls(self):
        conditions = next(conditions for conditions, rule in self.rules if "no-cache" in rule)
        pattern = conditions[0][1]
        for uri in ("/wp-admin/", "/wp-admin?x=1", "/wp-login.php", "/wp-login.php?redirect_to=x",
                    "/wp-json/wp/v2/posts", "/xmlrpc.php", "/wp-cron.php?doing_wp_cron=1"):
            self.assertIsNotNone(re.search(pattern, uri), uri)
        for uri in ("/wp-loginXphp", "/wp-administer", "/news/wp-login.php", "/article/"):
            self.assertIsNone(re.search(pattern, uri), uri)

    def test_account_security_controls_survive_regeneration(self):
        old = '# overwritten managed content\n# OWASP CRS\nInclude /etc/crs.conf\n'
        for _ in range(2):
            old = render_account_modsecurity_rules(
                [{"domain": "example.com"}], "u000001", old, custom_rules=True,
            )
            self.assertEqual(old.count('Include "/home/u000001/.runtime/stack/modsecurity-custom-rules.conf"'), 1)
            self.assertEqual(old.count('Include /etc/crs.conf'), 1)
            self.assertNotIn('overwritten managed content', old)

    def test_accounts_without_custom_rules_do_not_get_missing_include(self):
        rules = render_account_modsecurity_rules([{"domain": "example.com"}], "u000002")
        self.assertNotIn('modsecurity-custom-rules.conf', rules)
