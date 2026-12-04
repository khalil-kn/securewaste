from unittest.mock import patch

import pytest

from securewaste.web import cloud_client


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "file:///etc/passwd",
        "ftp://example.com",
        "https://user:password@example.com",
        "https://example.com?secret=value",
    ],
)
def test_unsafe_cloud_url_rejected(url):
    config = {
        "CLOUD_API_URL": url,
        "SYNC_TIMEOUT_SECONDS": 3,
    }
    with patch.object(cloud_client._opener, "open") as mocked:
        with pytest.raises(cloud_client.CloudError):
            cloud_client.get_json(config, "synthetic-token", "/api/v1/me")
        mocked.assert_not_called()


def test_redirect_blocked():
    assert cloud_client._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://example.com") is None


@pytest.mark.parametrize("body", [b"[]", b"not-json", b"x" * (2 * 1024 * 1024 + 1)])
def test_invalid_cloud_response_rejected(body):
    config = {
        "CLOUD_API_URL": "https://example.com",
        "SYNC_TIMEOUT_SECONDS": 3,
    }
    with patch.object(cloud_client._opener, "open") as mocked:
        response = mocked.return_value.__enter__.return_value
        response.read.return_value = body
        with pytest.raises(cloud_client.CloudError):
            cloud_client.get_json(config, "synthetic-token", "/api/v1/me")
        response.read.assert_called_once_with(cloud_client._MAX_RESPONSE_BYTES + 1)
