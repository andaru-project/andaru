import { Badge, Button, Card, Group, MultiSelect, NumberInput, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core';
import { newPortDraft, type PortChoiceGroup, type PortDraft } from '../addonPorts';
import { t } from '../i18n';
import type { AddonPortsSpec } from '../types';

// Protocol names read the same in every language.
const protocolOptions = ['tcp', 'udp'].map((value) => ({ value, label: value.toUpperCase() }));

function portLabel(d: PortDraft) {
  const range = d.lastPort !== '' ? `${d.port}–${d.lastPort}` : `${d.port}`;
  return `${range}/${d.protocol}`;
}

interface AddonPortsEditorProps {
  spec: AddonPortsSpec;
  drafts: PortDraft[];
  choices: PortChoiceGroup[];
  errors: Map<string, string>;
  readOnly: boolean;
  onChange(drafts: PortDraft[]): void;
}

// placesError is the first error on where a port listens.
function placesError(errors: Map<string, string>, i: number) {
  for (const [key, message] of errors) {
    if (key.startsWith(`ports/${i}/listen`)) return message;
  }
  return undefined;
}

export function AddonPortsEditor({ spec, drafts, choices, errors, readOnly, onChange }: AddonPortsEditorProps) {
  const update = (i: number, change: Partial<PortDraft>) => onChange(drafts.map((d, idx) => (idx === i ? { ...d, ...change } : d)));
  return (
    <Stack gap="sm">
      {errors.get('ports') && <Text size="sm" className="error-text" role="alert">{errors.get('ports')}</Text>}
      {drafts.length === 0 && <Text size="sm" c="dimmed">{t('addons.ports.none')}</Text>}
      {drafts.map((d, i) => {
        const title = d.name || String(i + 1);
        return (
          <Card key={d.key} withBorder padding="sm" aria-label={t('addons.ports.port.label', { title })} component="section">
            <Stack gap="xs">
              {d.fixed ? (
                <Group gap="xs" wrap="wrap">
                  <Text size="sm" fw={600}>{d.name}</Text>
                  <Badge variant="light" className="tabular">{portLabel(d)}</Badge>
                  {errors.get(`ports/${i}/port`) && <Text size="xs" className="error-text">{errors.get(`ports/${i}/port`)}</Text>}
                </Group>
              ) : (
                <SimpleGrid cols={{ base: 1, xs: 2, sm: 4 }} spacing="xs">
                  <TextInput
                    label={t('addons.ports.name')}
                    value={d.name}
                    disabled={readOnly}
                    error={errors.get(`ports/${i}/name`)}
                    onChange={(e) => update(i, { name: e.currentTarget.value })}
                  />
                  <Select
                    label={t('addons.ports.protocol')}
                    data={protocolOptions}
                    value={d.protocol}
                    allowDeselect={false}
                    disabled={readOnly}
                    error={errors.get(`ports/${i}/protocol`)}
                    onChange={(v) => update(i, { protocol: v === 'udp' ? 'udp' : 'tcp' })}
                  />
                  <NumberInput
                    label={t('addons.ports.port')}
                    min={1}
                    max={65535}
                    allowDecimal={false}
                    value={d.port}
                    disabled={readOnly}
                    error={errors.get(`ports/${i}/port`)}
                    onChange={(v) => update(i, { port: typeof v === 'number' ? v : '' })}
                  />
                  <NumberInput
                    label={t('addons.ports.lastPort')}
                    description={t('addons.ports.lastPort.description')}
                    min={1}
                    max={65535}
                    allowDecimal={false}
                    value={d.lastPort}
                    disabled={readOnly}
                    error={errors.get(`ports/${i}/lastPort`)}
                    onChange={(v) => update(i, { lastPort: typeof v === 'number' ? v : '' })}
                  />
                </SimpleGrid>
              )}
              <MultiSelect
                label={t('addons.ports.listensOn')}
                required
                searchable
                data={choices}
                value={d.places}
                disabled={readOnly}
                error={placesError(errors, i)}
                onChange={(places) => update(i, { places })}
              />
              {errors.get(`ports/${i}`) && <Text size="xs" className="error-text">{errors.get(`ports/${i}`)}</Text>}
              {!d.fixed && !readOnly && (
                <Group justify="flex-end">
                  <Button size="compact-xs" variant="subtle" color="red" aria-label={t('addons.ports.remove.label', { title })} onClick={() => onChange(drafts.filter((_, idx) => idx !== i))}>
                    {t('addons.ports.remove')}
                  </Button>
                </Group>
              )}
            </Stack>
          </Card>
        );
      })}
      {spec.userDefined && !readOnly && (
        <Group>
          <Button size="xs" variant="default" leftSection={<span aria-hidden="true">+</span>} onClick={() => onChange([...drafts, newPortDraft()])}>
            {t('addons.ports.add')}
          </Button>
        </Group>
      )}
    </Stack>
  );
}
