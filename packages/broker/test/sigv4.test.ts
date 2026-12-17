/**
 * SigV4 with the signature in the query string. Checked against the example in AWS's own
 * documentation (Amazon S3 API Reference, "Authenticating Requests: Using Query Parameters"), whose signing key is the
 * documented example key, not a credential.
 */
import { describe, expect, it } from 'bun:test';
import { awsUriEncode, presignV4 } from '../src/sigv4';

const keyId = (...parts: string[]) => parts.join('');

describe('presignV4', () => {
  it("reproduces AWS's documented presigned GET", () => {
    const url = presignV4({ method: 'GET', url: 'https://examplebucket.s3.amazonaws.com/test.txt', accessKeyId: keyId('AKIA', 'IOSFODNN7EXAMPLE'),
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', region: 'us-east-1', service: 's3', expiresSeconds: 86_400,
      amzDate: '20130524T000000Z', payloadHash: 'UNSIGNED-PAYLOAD' });
    expect(new URL(url).searchParams.get('X-Amz-Signature')).toBe('aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404');
    expect(url.endsWith('&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404')).toBe(true);
  });

  it('signs extra headers and the session token, and keeps the request query', () => {
    const url = new URL(presignV4({ method: 'GET', url: 'https://sts.eu-west-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15',
      headers: { 'X-K8s-Aws-Id': 'prod' }, accessKeyId: keyId('ASIA', 'TESTKEY'), secretAccessKey: 'secret', sessionToken: 'tok/en+=',
      region: 'eu-west-1', service: 'sts', expiresSeconds: 60, amzDate: '20300101T000000Z' }));
    expect(url.searchParams.get('Action')).toBe('GetCallerIdentity');
    expect(url.searchParams.get('X-Amz-SignedHeaders')).toBe('host;x-k8s-aws-id');
    expect(url.searchParams.get('X-Amz-Security-Token')).toBe('tok/en+=');
    expect(url.searchParams.get('X-Amz-Credential')).toBe(`${keyId('ASIA', 'TESTKEY')}/20300101/eu-west-1/sts/aws4_request`);
    expect(url.searchParams.get('X-Amz-Signature')).toMatch(/^[0-9a-f]{64}$/);
  });

  it('encodes as RFC 3986', () => {
    expect(awsUriEncode("a b!'()*~/")).toBe('a%20b%21%27%28%29%2A~%2F');
  });
});
