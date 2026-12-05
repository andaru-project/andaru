import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from '@dnd-kit/core';
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ActionIcon, Badge, Button, Drawer, Group, Input, ScrollArea, Stack, Table, Text, VisuallyHidden } from '@mantine/core';
import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { errorsFollowingRows, hasErrorWithin, holdsUnresolved, isNewErrors, newRowDraft, propertyVisible, unresolvedSecret, type AddonRowDraft, type AddonRowSecret } from '../addons';
import { t } from '../i18n';
import type { AddonProperty } from '../types';
import { AddonFields, type AddonFormContext } from './AddonPropertyForm';
import { EditMark, Grip } from './Marks';

interface AddonObjectListProps {
  prop: AddonProperty;
  title: ReactNode;
  description?: ReactNode;
  rows: AddonRowDraft[];
  // path is the list's JSON Pointer; row i is at `${path}/${i}`.
  path: string;
  context: AddonFormContext;
  onRows(rows: AddonRowDraft[]): void;
}

// cellText is a row's value as its table cell shows it.
function cellText(item: AddonProperty, values: Record<string, unknown>, context: AddonFormContext): string {
  if (!propertyVisible(item, values)) return '';
  const value = values[item.name];
  switch (item.type) {
    case 'boolean':
      return value ? t('addons.list.on') : t('addons.list.off');
    case 'enum':
      return (Array.isArray(value) ? value : []).map((v) => item.options?.find((o) => o.value === v)?.title || String(v)).join(', ');
    case 'string-list':
      return typeof value === 'string' ? value.split('\n').filter((line) => line.trim() !== '').join(', ') : '';
    case 'zone-reference':
      return context.zones.find((z) => z.id === value)?.name ?? String(value ?? '');
    case 'certificate-reference': {
      if (typeof value !== 'string' || value === '') return '';
      return [...context.certificates, ...context.cas].find((c) => c.id === value)?.name ?? t('addons.form.missing', { value });
    }
    case 'secret-reference': {
      const secret = value as AddonRowSecret | undefined;
      if (!secret || secret.removed) return '';
      if (secret.input !== '') return t('addons.list.secret.set');
      if (secret.existing?.unresolved) return t('addons.list.secret.unresolved');
      return secret.existing?.isSet ? t('addons.list.secret.set') : '';
    }
    case 'object-list':
      return String(Array.isArray(value) ? value.length : 0);
    case 'text':
      return typeof value === 'string' ? value.split('\n')[0] : '';
    default:
      return value === undefined || value === null ? '' : String(value);
  }
}

function ListRow({
  row, rowPath, name, items, columns, context, unlocked, onEdit, onDelete,
}: {
  row: AddonRowDraft;
  items: AddonProperty[];
  rowPath: string;
  // name is the row in button labels: its key, or the list's title and its place.
  name: string;
  columns: AddonProperty[];
  context: AddonFormContext;
  unlocked: boolean;
  onEdit(): void;
  onDelete(): void;
}) {
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id: row.id, disabled: !unlocked });
  const failed = hasErrorWithin(context.errors, rowPath);
  const unresolved = holdsUnresolved(items, row.values);
  return (
    <Table.Tr ref={setNodeRef} className="rule" data-error-row={failed || undefined} data-dragging={isDragging || undefined} style={{ transform: CSS.Translate.toString(transform), transition }}>
      {unlocked && (
        <Table.Td data-label={t('addons.list.position')}>
          <ActionIcon className="widget-grip" size="lg" variant="subtle" color="gray" ref={setActivatorNodeRef} {...attributes} {...listeners} aria-label={t('addons.list.move.label', { name })}>
            <Grip />
          </ActionIcon>
        </Table.Td>
      )}
      {columns.map((item, index) => (
        <Table.Td key={item.name} data-label={item.title || item.name}>
          <Group gap={6} wrap="nowrap">
            {index === 0 && failed && <Badge size="xs" color="red" variant="light" className="plain-badge">{t('addons.list.error')}</Badge>}
            {index === 0 && unresolved && <Badge size="xs" color="orange" variant="light" className="plain-badge">{t('addons.list.secret.unresolvedBadge')}</Badge>}
            <Text size="sm" className={unresolvedSecret(item, row.values) ? 'addon-cell error-text' : 'addon-cell'}>{cellText(item, row.values, context)}</Text>
          </Group>
        </Table.Td>
      ))}
      <Table.Td className="rule-actions">
        <Group gap="xs" wrap="nowrap">
          <Button size="compact-xs" variant="default" disabled={unlocked} data-error-edit={failed || undefined} aria-label={context.readOnly ? t('addons.list.view.label', { name }) : t('addons.list.edit.label', { name })} onClick={onEdit}>
            {context.readOnly ? t('addons.list.view') : t('addons.list.edit')}
          </Button>
          {!context.readOnly && (
            <Button size="compact-xs" variant="subtle" color="red" disabled={unlocked} aria-label={t('addons.list.delete.label', { name })} onClick={onDelete}>{t('addons.list.delete')}</Button>
          )}
        </Group>
      </Table.Td>
    </Table.Tr>
  );
}

// Every open drawer closes on Escape, so a drawer tells the one it sits in that it is open: that one then leaves
// Escape to it, and the edits in the outer drawer survive.
const NestedDrawerOpen = createContext<((open: boolean) => void) | undefined>(undefined);

// AddonObjectList is an object-list's rows as a table of its columns. A row is edited in a drawer that holds the
// same form, a nested list's table included; nothing is saved until the settings are.
export function AddonObjectList({ prop, title, description, rows, path, context, onRows }: AddonObjectListProps) {
  const items = prop.items ?? [];
  const columns = (prop.columns?.length ? prop.columns : [prop.key ?? items[0]?.name])
    .flatMap((name) => items.filter((item) => item.name === name));
  const plainTitle = prop.title || prop.name;
  const [editing, setEditing] = useState<{ index: number; row: AddonRowDraft }>();
  // The drawer's errors: moves of its nested rows change them, and reach the form only with Done.
  const [drawerErrors, setDrawerErrors] = useState(context.errors);
  const [openedWith, setOpenedWith] = useState(context.errors);
  function edit(index: number, row: AddonRowDraft) {
    setDrawerErrors(context.errors);
    setOpenedWith(context.errors);
    setEditing({ index, row });
  }
  const drawerContext: AddonFormContext = { ...context, errors: drawerErrors, updateErrors: (update) => setDrawerErrors(update) };
  const [unlocked, setUnlocked] = useState(false);
  const [nestedOpen, setNestedOpen] = useState(false);
  const tellOuter = useContext(NestedDrawerOpen);
  const open = editing !== undefined;
  useEffect(() => {
    tellOuter?.(open);
    return () => tellOuter?.(false);
  }, [tellOuter, open]);
  // New errors in the list lock its order, so the Edit button of a refused row can take the focus.
  const [seenErrors, setSeenErrors] = useState(context.errors);
  if (seenErrors !== context.errors) {
    setSeenErrors(context.errors);
    if (isNewErrors(context.errors) && hasErrorWithin(context.errors, path)) setUnlocked(false);
  }
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );
  const listError = context.errors.get(path);
  const label = (row: AddonRowDraft, index: number) => {
    const key = prop.key ? row.values[prop.key] : undefined;
    return typeof key === 'string' && key ? key : t('addons.list.row', { title: plainTitle, number: index + 1 });
  };

  // Errors name rows by index: when rows move or go, their errors go with them.
  function reorder(next: AddonRowDraft[]) {
    context.updateErrors((errors) => errorsFollowingRows(errors, path, rows, next));
    onRows(next);
  }

  function drop({ active, over }: DragEndEvent) {
    if (!over || active.id === over.id) return;
    const from = rows.findIndex((row) => row.id === active.id);
    const to = rows.findIndex((row) => row.id === over.id);
    reorder(arrayMove(rows, from, to));
  }

  const adding = editing !== undefined && editing.index >= rows.length;
  const drawerTitle = adding
    ? t('addons.list.add.label', { title: plainTitle })
    : editing
      ? context.readOnly
        ? t('addons.list.view.title', { title: plainTitle, row: label(editing.row, editing.index) })
        : t('addons.list.edit.title', { title: plainTitle, row: label(editing.row, editing.index) })
      : '';

  function commit(event: FormEvent) {
    // The drawer sits in a portal, but React still bubbles its submit up to the settings form.
    event.preventDefault();
    event.stopPropagation();
    if (!editing) return;
    onRows(adding ? [...rows, editing.row] : rows.with(editing.index, editing.row));
    // Errors that changed under the drawer (a reload, a save) win over its copy.
    context.updateErrors((latest) => (latest === openedWith ? drawerErrors : latest));
    setEditing(undefined);
  }

  return (
    <Stack gap={6} className="addon-object-list">
      <Group justify="space-between" align="flex-end" wrap="wrap" gap="xs">
        <div>
          <Input.Label component="div">{title}</Input.Label>
          {description && <Text size="xs" c="dimmed" component="div">{description}</Text>}
        </div>
        {!context.readOnly && (
          <Group gap="xs">
            {rows.length > 1 && (
              <Button size="xs" variant="default" leftSection={<EditMark editing={unlocked} />} aria-label={unlocked ? t('addons.list.order.done.label', { title: plainTitle }) : t('addons.list.order.edit.label', { title: plainTitle })} onClick={() => setUnlocked(!unlocked)}>
                {unlocked ? t('common.done') : t('addons.list.order.edit')}
              </Button>
            )}
            <Button size="xs" disabled={unlocked} aria-label={t('addons.list.add.label', { title: plainTitle })} onClick={() => edit(rows.length, newRowDraft(items))}>{t('addons.list.add')}</Button>
          </Group>
        )}
      </Group>

      {rows.length === 0 ? (
        <Text size="sm" c="dimmed">{t('addons.list.empty')}</Text>
      ) : (
        <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={drop}>
          <SortableContext items={rows.map((row) => row.id)} strategy={verticalListSortingStrategy}>
            <ScrollArea>
              <Table className="data-table addon-rows" verticalSpacing="xs" aria-label={plainTitle}>
                <Table.Thead>
                  <Table.Tr>
                    {unlocked && <Table.Th><VisuallyHidden>{t('addons.list.move')}</VisuallyHidden></Table.Th>}
                    {columns.map((item) => <Table.Th key={item.name}>{item.title || item.name}</Table.Th>)}
                    <Table.Th><VisuallyHidden>{t('addons.list.actions')}</VisuallyHidden></Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {rows.map((row, index) => (
                    <ListRow
                      key={row.id}
                      row={row}
                      rowPath={`${path}/${index}`}
                      name={label(row, index)}
                      items={items}
                      columns={columns}
                      context={context}
                      unlocked={unlocked}
                      onEdit={() => edit(index, row)}
                      onDelete={() => reorder(rows.filter((r) => r !== row))}
                    />
                  ))}
                </Table.Tbody>
              </Table>
            </ScrollArea>
          </SortableContext>
        </DndContext>
      )}
      {unlocked && <Text c="dimmed" size="sm">{t('addons.list.order.hint')}</Text>}
      {listError && <Text size="xs" className="error-text" role="alert">{listError}</Text>}

      <Drawer opened={open} onClose={() => setEditing(undefined)} closeOnEscape={!nestedOpen} position="right" size="md" title={drawerTitle} lockScroll={false} closeButtonProps={{ 'aria-label': t('common.close') }}>
        {editing && (
          <NestedDrawerOpen.Provider value={setNestedOpen}>
            <form onSubmit={commit} noValidate>
              <Stack>
                <AddonFields
                  properties={items}
                  draft={{ values: editing.row.values, secretInputs: {}, secretRemovals: {}, existingSecrets: {} }}
                  path={`${path}/${editing.index}`}
                  context={drawerContext}
                  onChange={(next) => setEditing({ ...editing, row: { ...editing.row, values: next.values } })}
                />
                <Group justify="flex-end" gap="xs" className="drawer-actions">
                  {context.readOnly ? (
                    <Button variant="default" onClick={() => setEditing(undefined)}>{t('common.close')}</Button>
                  ) : (
                    <>
                      <Button variant="default" onClick={() => setEditing(undefined)}>{t('common.cancel')}</Button>
                      <Button type="submit">{adding ? t('addons.list.add') : t('common.done')}</Button>
                    </>
                  )}
                </Group>
              </Stack>
            </form>
          </NestedDrawerOpen.Provider>
        )}
      </Drawer>
    </Stack>
  );
}
