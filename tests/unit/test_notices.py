from threading import Event
from unittest.mock import Mock

import pytest

from app.notices import Inbox


def test_monitor_stops_on_revoked_permission():
    inbox = Inbox(Mock())
    inbox.poll = Mock(side_effect=PermissionError())
    stop = Event()
    with pytest.raises(PermissionError):
        inbox.serve(Mock(), stop)
    inbox.poll.assert_called_once()


def test_monitor_backoff_does_not_log_exception_text(caplog):
    inbox = Inbox(Mock())
    admin = Mock()
    inbox.poll = Mock(side_effect=[ConnectionError("sensitive detail"), 0])
    stop = Mock()
    stop.is_set.side_effect = [False, False, True]
    inbox.serve(admin, stop)
    assert "sensitive detail" not in caplog.text
    assert "Operations monitor unavailable" in caplog.text
    assert inbox.poll.call_count == 2
    assert all(args.args == (30,) for args in stop.wait.call_args_list)


def test_stopped_monitor_does_not_poll():
    stop = Event()
    stop.set()
    inbox = Inbox(Mock())
    inbox.serve(Mock(), stop)
    inbox.events.transaction.assert_not_called()
