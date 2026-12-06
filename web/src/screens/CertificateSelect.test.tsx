import { afterEach, expect, it, vi } from 'vitest';
import userEvent from '@testing-library/user-event';
import { render, screen } from '../test/render';
import { caPem, issuedPem, selfSignedPem } from '../test/pem';
import { CertificateSelect, type CertificateChoice } from './CertificateSelect';

afterEach(() => vi.useRealTimers());

const certificates: CertificateChoice[] = [
  { id: 'crt_old', name: 'Old', subject: 'CN=old', notAfter: '2026-01-01T00:00:00Z' },
  { id: 'crt_lost', name: 'Lost key', subject: 'CN=lost', notAfter: '2027-01-01T00:00:00Z', keyRef: { secret: 'crt_lost.key', isSet: true, version: '1', unresolved: true } },
];
const select = () => screen.getByLabelText('Certificate', { selector: 'input' });

it('warns of an expired choice and links to the certificates in a new tab', () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-05T10:00:00Z'));
  render(<CertificateSelect canManage label="Certificate" certificates={certificates} value="crt_old" onChange={vi.fn()} />);

  expect(select()).toHaveValue('Old (CN=old)');
  expect(screen.getByText('Selected certificate is expired')).toBeInTheDocument();
  expect(screen.queryByText('Certificate private key is unresolved')).not.toBeInTheDocument();
  const link = screen.getByRole('link', { name: 'Manage certificates' });
  expect(link).toHaveAttribute('href', '/system/certificates');
  expect(link).toHaveAttribute('target', '_blank');
  expect(link).toHaveAttribute('rel', 'noopener noreferrer');
});

it('warns of an unresolved key only where the key matters', () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-05T10:00:00Z'));
  const { unmount } = render(<CertificateSelect canManage label="Certificate" certificates={certificates} value="crt_lost" onChange={vi.fn()} />);
  expect(screen.getByText('Certificate private key is unresolved')).toBeInTheDocument();
  expect(screen.queryByText('Selected certificate is expired')).not.toBeInTheDocument();
  unmount();

  render(<CertificateSelect label="Certificate" certificates={certificates} value="crt_lost" needsKey={false} canManage={false} onChange={vi.fn()} />);
  expect(screen.queryByText('Certificate private key is unresolved')).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'View certificates' })).toBeInTheDocument();
});

it('calls a saved ID missing only when the list was read', () => {
  const { unmount } = render(<CertificateSelect canManage label="Certificate" certificates={certificates} value="crt_gone" manageLink={false} onChange={vi.fn()} />);
  expect(select()).toHaveValue('crt_gone (missing)');
  expect(screen.queryByRole('link')).not.toBeInTheDocument();
  unmount();

  render(<CertificateSelect canManage label="Certificate" certificates={null} value="crt_gone" onChange={vi.fn()} />);
  expect(select()).toHaveValue('crt_gone');
});

it('judges the expiry again when the parent changes the choice', () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-12-05T10:00:00Z'));
  const soon: CertificateChoice[] = [{ id: 'crt_soon', name: 'Soon', notAfter: '2026-12-05T10:01:00Z' }];
  const { rerender } = render(<CertificateSelect canManage label="Certificate" certificates={soon} value="" onChange={vi.fn()} />);
  vi.setSystemTime(new Date('2026-12-05T10:02:00Z'));
  rerender(<CertificateSelect canManage label="Certificate" certificates={soon} value="crt_soon" onChange={vi.fn()} />);
  expect(screen.getByText('Selected certificate is expired')).toBeInTheDocument();
});

it('trusts CAs and self-signed certificates only', async () => {
  const trusted: CertificateChoice[] = [
    { id: 'crt_self', name: 'Self', certPem: selfSignedPem },
    { id: 'crt_issued', name: 'Issued', certPem: issuedPem },
    { id: 'crt_nopem', name: 'No PEM' },
  ];
  const cas: CertificateChoice[] = [{ id: 'ca_lab', name: 'Lab CA' }];
  render(<CertificateSelect canManage label="Certificate" certificates={trusted} cas={cas} needsKey={false} value="" onChange={vi.fn()} />);
  await userEvent.click(select());
  expect(screen.getByRole('option', { name: 'Lab CA' })).toBeInTheDocument();
  expect(screen.getByRole('option', { name: 'Self' })).toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'Issued' })).not.toBeInTheDocument();
  expect(screen.queryByRole('option', { name: 'No PEM' })).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Manage certificate authorities' })).toHaveAttribute('href', '/system/certificates?tab=cas');
});

it('lists a server certificate added as a trusted CA with the self-signed certificates', async () => {
  const cas: CertificateChoice[] = [
    { id: 'ca_lab', name: 'Lab CA', certPem: caPem },
    { id: 'ca_nas', name: 'NAS', certPem: selfSignedPem },
  ];
  render(<CertificateSelect canManage label="Certificate" certificates={[]} cas={cas} needsKey={false} value="" onChange={vi.fn()} />);
  await userEvent.click(select());
  const group = (name: string) => screen.getByRole('option', { name }).closest('[class*="-group"]')?.textContent ?? '';
  expect(group('Lab CA')).toContain('Certificate authorities');
  expect(group('NAS')).toContain('Self-signed certificates');
});
