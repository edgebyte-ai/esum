"""Offline CLI coverage for Discourse notification and private-message reads."""

import json

from esum.core.errors import EXIT_LOGIN_NEEDED, EXIT_OK
from support.discourse import BASE, backend, cli, engine_sites, forum_registry, json_resp  # noqa: F401


def test_notifications_are_recent_and_read_only(cli, backend):
    url = f"{BASE}/notifications.json?recent=true&limit=3"
    backend.overrides[url] = json_resp(url, {"notifications": [
        {"id": 1, "notification_type": 2, "read": False, "created_at": "2026-10-25T13:01:00Z",
         "slug": "example-topic", "topic_id": 44, "post_number": 5,
         "data": {"display_username": "alice", "topic_title": "Example topic", "excerpt": "<b>A reply</b>"}},
        {"id": 2, "notification_type": 900, "read": True, "data": None},
        {"id": 3, "notification_type": 12, "read": False, "data": {"badge_name": "Example badge"}},
    ]})
    code, out, _ = cli("--json", "forum", "notifications", "--limit", "3")
    assert code == EXIT_OK
    rows = json.loads(out)["data"]["notifications"]
    assert rows[0] == {"id": 1, "type": "replied", "read": False, "date": "2026-10-25T13:01:00+00:00",
                       "title": "Example topic", "slug": "example-topic", "topic_id": 44, "post_number": 5,
                       "user": "alice", "snippet": "A reply", "url": f"{BASE}/t/example-topic/44/5"}
    assert rows[1]["type"] == 900 and rows[1]["read"] is True and rows[1]["url"] is None
    assert rows[2]["type"] == "granted_badge" and rows[2]["snippet"] == "Example badge"

    code, out, _ = cli("--json", "forum", "notifications", "--limit", "3", "--unread")
    assert code == EXIT_OK
    assert [row["id"] for row in json.loads(out)["data"]["notifications"]] == [1, 3]
    code, out, _ = cli("forum", "notifications", "--limit", "3")
    assert code == EXIT_OK and "notifications[3]" in out and "A reply" in out
    assert [(r.method, r.url) for r in backend.requests] == [("GET", url)] * 3


def test_messages_use_current_user_and_filter_before_limiting(cli, backend):
    url = f"{BASE}/topics/private-messages/SCRUBBED.json"
    backend.overrides[url] = json_resp(url, {"topic_list": {"topics": [
        {"id": 1, "title": "Already read", "unread_posts": 0},
        {"id": 2, "title": "New reply", "unread_posts": 1, "posts_count": 5,
         "last_posted_at": "2026-10-25T14:02:00Z", "last_poster_username": "alice"},
        {"id": 3, "title": "New conversation", "unread_posts": 0, "new": True},
        {"id": 4, "title": "Unseen conversation", "unread_posts": 0, "unseen": True},
    ]}})
    code, out, _ = cli("--json", "forum", "messages", "--unread", "--limit", "3")
    assert code == EXIT_OK
    rows = json.loads(out)["data"]["messages"]
    assert [row["id"] for row in rows] == [2, 3, 4]
    assert rows[0] == {"id": 2, "title": "New reply", "unread_posts": 1, "unread": True, "new": False,
                       "posts_count": 5, "last": "2026-10-25T14:02:00+00:00", "last_poster": "alice"}
    assert all(row["new"] and not row["unread"] for row in rows[1:])
    assert [(r.method, r.url) for r in backend.requests] == [("GET", f"{BASE}/session/current.json"),
                                                          ("GET", url)]


def test_messages_take_an_explicit_username_without_a_session_lookup(cli, backend):
    url = f"{BASE}/topics/private-messages/us%C3%A9r.json"
    backend.overrides[url] = json_resp(url, {"topic_list": {"topics": [
        {"id": 4, "title": "First topic"}, {"id": 5, "title": "Second topic"},
    ]}})
    code, out, _ = cli("forum", "messages", "--user", "usér", "--limit", "1")
    assert code == EXIT_OK and "messages[1]" in out and "First topic" in out and "Second topic" not in out
    assert [(r.method, r.url) for r in backend.requests] == [("GET", url)]


def test_messages_require_login(cli, backend):
    backend.logged_in = False
    code, out, _ = cli("forum", "messages")
    assert code == EXIT_LOGIN_NEEDED and "private messages require a logged-in user" in out
    assert backend.paths() == ["/session/current.json"]

    url = f"{BASE}/topics/private-messages/alice.json"
    backend.overrides[url] = json_resp(url, {"error_type": "not_logged_in"}, status=403)
    code, out, _ = cli("forum", "messages", "--user", "alice")
    assert code == EXIT_LOGIN_NEEDED and "LOGIN NEEDED" in out
