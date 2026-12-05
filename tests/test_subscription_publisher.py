import pytest

from panel.subscription_publisher import R2SubscriptionPublisher


PUBLISHER_URL = 'https://subscriptions.example.invalid'


class FakeS3Client:
    def __init__(self):
        self.objects = {}
        self.calls = []

    def put_object(self, **kwargs):
        self.calls.append(('put', kwargs))
        self.objects[kwargs['Key']] = kwargs

    def delete_object(self, **kwargs):
        self.calls.append(('delete', kwargs))
        self.objects.pop(kwargs['Key'], None)

    def list_objects_v2(self, **kwargs):
        prefix = kwargs['Prefix']
        keys = sorted(key for key in self.objects if key.startswith(prefix))
        return {'Contents': [{'Key': key} for key in keys]}


def test_publish_uses_token_paths_content_types_and_no_store_cache_policy():
    client = FakeS3Client()
    publisher = R2SubscriptionPublisher(
        client, 'subscriptions', PUBLISHER_URL,
    )

    publisher.publish('a' * 43, {
        'subscription.txt': ('text/plain', 'dmxlc3M6Ly8K\n'),
        'clash.yaml': ('text/yaml', 'proxies: []\n'),
    })

    shadowrocket = client.objects['invite/' + 'a' * 43 + '/subscription.txt']
    mihomo = client.objects['invite/' + 'a' * 43 + '/clash.yaml']
    assert shadowrocket['Body'] == b'dmxlc3M6Ly8K\n'
    assert shadowrocket['ContentType'] == 'text/plain; charset=utf-8'
    assert mihomo['ContentType'] == 'text/yaml; charset=utf-8'
    assert shadowrocket['CacheControl'] == 'no-store'
    assert publisher.invite_url('a' * 43) == (
        f'{PUBLISHER_URL}/invite/' + 'a' * 43
    )


def test_delete_and_list_tokens_cover_only_valid_invite_objects():
    client = FakeS3Client()
    publisher = R2SubscriptionPublisher(
        client, 'subscriptions', PUBLISHER_URL,
    )
    publisher.publish('a' * 43, {
        'subscription.txt': ('text/plain', 'one'),
        'clash.yaml': ('text/yaml', 'one-yaml'),
    })
    publisher.publish('b' * 43, {
        'subscription.txt': ('text/plain', 'two'),
        'clash.yaml': ('text/yaml', 'two-yaml'),
    })
    client.objects['invite/not-a-token/unrelated.txt'] = {}

    assert publisher.list_tokens() == {'a' * 43, 'b' * 43}
    publisher.delete('a' * 43)

    assert 'invite/' + 'a' * 43 + '/subscription.txt' not in client.objects
    assert 'invite/not-a-token/unrelated.txt' in client.objects


def test_publish_rejects_a_partial_profile_without_uploading_any_object():
    client = FakeS3Client()
    publisher = R2SubscriptionPublisher(
        client, 'subscriptions', PUBLISHER_URL,
    )

    with pytest.raises(ValueError, match='both subscription resources'):
        publisher.publish('a' * 43, {
            'subscription.txt': ('text/plain', 'dmxlc3M6Ly8K\n'),
        })

    assert client.calls == []
    assert client.objects == {}


def test_repeated_publish_replaces_the_same_two_objects():
    client = FakeS3Client()
    publisher = R2SubscriptionPublisher(
        client, 'subscriptions', PUBLISHER_URL,
    )

    for content in ('first', 'updated'):
        publisher.publish('a' * 43, {
            'subscription.txt': ('text/plain', content),
            'clash.yaml': ('text/yaml', content),
        })

    assert set(client.objects) == {
        'invite/' + 'a' * 43 + '/subscription.txt',
        'invite/' + 'a' * 43 + '/clash.yaml',
    }
    assert client.objects['invite/' + 'a' * 43 + '/subscription.txt']['Body'] == b'updated'
    assert client.objects['invite/' + 'a' * 43 + '/clash.yaml']['Body'] == b'updated'
