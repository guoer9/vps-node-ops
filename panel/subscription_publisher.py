"""Publish account subscriptions to a private R2 bucket with a public custom domain."""

import os
import re
from urllib.parse import urlsplit


TOKEN = re.compile(r'[A-Za-z0-9_-]{43}')
RESOURCES = {
    'subscription.txt': 'text/plain; charset=utf-8',
    'clash.yaml': 'text/yaml; charset=utf-8',
}


class R2SubscriptionPublisher:
    def __init__(self, client, bucket, public_base_url):
        parsed = urlsplit(public_base_url)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username
                or parsed.password or parsed.path not in ('', '/')
                or parsed.query or parsed.fragment):
            raise ValueError('subscription public base URL must be an HTTPS hostname')
        self.client = client
        self.bucket = bucket
        self.public_base_url = f'https://{parsed.netloc}'

    def invite_url(self, token):
        self._validate_token(token)
        return f'{self.public_base_url}/invite/{token}'

    def publish(self, token, resources):
        self._validate_token(token)
        if not isinstance(resources, dict) or set(resources) != set(RESOURCES):
            raise ValueError('both subscription resources are required')
        for resource, (content_type, content) in resources.items():
            if resource not in RESOURCES or not isinstance(content, str):
                raise ValueError('unsupported subscription resource')
            if content_type != RESOURCES[resource].split(';', 1)[0]:
                raise ValueError('subscription content type does not match its resource')
            self.client.put_object(
                Bucket=self.bucket,
                Key=f'invite/{token}/{resource}',
                Body=content.encode('utf-8'),
                ContentType=RESOURCES[resource],
                CacheControl='no-store',
            )

    def delete(self, token):
        self._validate_token(token)
        for resource in RESOURCES:
            self.client.delete_object(
                Bucket=self.bucket,
                Key=f'invite/{token}/{resource}',
            )

    def list_objects(self):
        keys = set()
        request = {'Bucket': self.bucket, 'Prefix': 'invite/'}
        while True:
            response = self.client.list_objects_v2(**request)
            for item in response.get('Contents', []):
                parts = item.get('Key', '').split('/')
                if (len(parts) == 3 and parts[0] == 'invite'
                        and parts[2] in RESOURCES and TOKEN.fullmatch(parts[1])):
                    keys.add(item['Key'])
            if not response.get('IsTruncated'):
                return keys
            continuation = response.get('NextContinuationToken')
            if not continuation or continuation == request.get('ContinuationToken'):
                raise RuntimeError('subscription object listing did not advance')
            request['ContinuationToken'] = continuation

    def list_tokens(self):
        return {key.split('/')[1] for key in self.list_objects()}

    @staticmethod
    def _validate_token(token):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise ValueError('subscription token is invalid')


def from_environment():
    names = (
        'VPS_SUBSCRIPTION_PUBLIC_BASE_URL',
        'VPS_SUBSCRIPTION_R2_ENDPOINT_URL',
        'VPS_SUBSCRIPTION_R2_BUCKET',
        'AWS_ACCESS_KEY_ID',
        'AWS_SECRET_ACCESS_KEY',
    )
    settings = {name: os.environ.get(name, '').strip() for name in names}
    configured = any(settings.values())
    if not configured:
        return None
    if not all(settings.values()):
        raise RuntimeError('R2 subscription publishing configuration is incomplete')

    endpoint = urlsplit(settings['VPS_SUBSCRIPTION_R2_ENDPOINT_URL'])
    if endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username or endpoint.password:
        raise RuntimeError('R2 endpoint must use HTTPS')
    try:
        import boto3
    except ImportError:
        raise RuntimeError('R2 publishing requires the boto3 runtime package') from None

    client = boto3.client(
        's3',
        endpoint_url=settings['VPS_SUBSCRIPTION_R2_ENDPOINT_URL'],
        region_name='auto',
        aws_access_key_id=settings['AWS_ACCESS_KEY_ID'],
        aws_secret_access_key=settings['AWS_SECRET_ACCESS_KEY'],
    )
    return R2SubscriptionPublisher(
        client,
        settings['VPS_SUBSCRIPTION_R2_BUCKET'],
        settings['VPS_SUBSCRIPTION_PUBLIC_BASE_URL'],
    )
