from pathlib import Path


ROUTES = Path(__file__).parents[1] / 'panel' / 'panel-routes.caddy'


def test_public_panel_routes_allow_only_machine_readable_subscriptions():
    content = ROUTES.read_text()

    assert 'method GET HEAD' in content
    assert 'subscription[.]txt|clash[.]yaml' in content
    assert 'reverse_proxy 127.0.0.1:19092' in content
    assert '/panel/' not in content
    assert '/node/' not in content
    assert 'traffic[.]json' not in content
    assert 'latency[.]json' not in content
    assert 'monitor[.]json' not in content
    assert 'users[.]json' not in content
    assert 'console.js' not in content
    assert 'console.css' not in content


def test_public_panel_routes_do_not_expose_write_methods_or_wildcard_invites():
    content = ROUTES.read_text()

    assert 'POST' not in content
    assert 'path_regexp ^/invite/[A-Za-z0-9_-]{43}/(subscription[.]txt|clash[.]yaml)$' in content
    assert 'path /invite/' not in content
