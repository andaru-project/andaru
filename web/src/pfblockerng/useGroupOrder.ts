import { KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type Announcements, type DragEndEvent, type UniqueIdentifier } from '@dnd-kit/core';
import { arrayMove, sortableKeyboardCoordinates } from '@dnd-kit/sortable';
import { useState } from 'react';
import { ApiError, reportError } from '../api';
import { t } from '../i18n';
import type { PfbGroup, PfbKind } from '../pfblockerng';
import type { OrderedList, SavedObject } from '../types';

// useGroupOrder is the groups of a kind in the order they apply, which a drag changes, and the changes made in their table.
export function useGroupOrder<L extends PfbGroup>({ lists, family, save, onSaved, onReload, onSessionLost }: {
  lists: OrderedList<L>; family: PfbKind; save(ids: string[], version: string): Promise<unknown>; onSaved(): Promise<void>; onReload(): Promise<void>; onSessionLost(): void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [moved, setMoved] = useState<string[]>();
  const sensors = useSensors(useSensor(PointerSensor, { activationConstraint: { distance: 4 } }), useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }));
  const all = lists.items;

  async function change(send: () => Promise<unknown>) {
    setBusy(true);
    setError('');
    try {
      await send();
      // The rows show what was saved once the page has read it, not the order or state before.
      await onSaved();
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.status === 412) setError(t('pfb.lists.conflict'));
      else reportError(requestError, onSessionLost, setError);
      if (requestError instanceof ApiError && requestError.status === 401) return;
      await onReload();
    } finally {
      setMoved(undefined);
      setBusy(false);
    }
  }

  // The family's lists in Core's order. A move saves the whole order, the other family's lists where they were.
  const saved = all.filter((i) => i.value.family === family).map((i) => i.value.id);
  const order = moved ? [...moved, ...saved.filter((id) => !moved.includes(id))] : saved;
  const byID = new Map(all.map((i) => [i.value.id, i]));
  const items: Array<SavedObject<L>> = order.flatMap((id) => byID.get(id) ?? []);
  const title = (id: UniqueIdentifier) => byID.get(String(id))?.value.name ?? t('pfb.lists.drag.theList');
  const where = (id: UniqueIdentifier) => t('common.drag.place', { position: order.indexOf(String(id)) + 1, total: order.length });
  const announcements: Announcements = {
    onDragStart: ({ active }) => t('common.drag.start', { item: title(active.id), place: where(active.id) }),
    onDragOver: ({ active, over }) => (over ? t('common.drag.over', { item: title(active.id), place: where(over.id) }) : undefined),
    onDragEnd: ({ active, over }) => (over ? t('common.drag.end', { item: title(active.id), place: where(over.id) }) : t('common.drag.putBack', { item: title(active.id) })),
    onDragCancel: ({ active }) => t('common.drag.cancel', { item: title(active.id), place: where(active.id) }),
  };
  function onDragEnd({ active, over }: DragEndEvent) {
    const from = order.indexOf(String(active.id));
    const to = over ? order.indexOf(String(over.id)) : -1;
    // A row that a read took away during the drag moves nothing.
    if (busy || from < 0 || to < 0 || from === to) return;
    const next = arrayMove(order, from, to);
    setMoved(next);
    let k = 0;
    const whole = all.map((i) => (i.value.family === family ? next[k++] : i.value.id));
    void change(() => save(whole, lists.version)).then(() => { if (document.activeElement === document.body) document.getElementById(`grip-${active.id}`)?.focus(); });
  }

  const dnd = { sensors, collisionDetection: closestCenter, onDragEnd, accessibility: { announcements, screenReaderInstructions: { draggable: t('pfb.lists.drag.instructions') } } };
  return { items, order, busy, error, setError, change, dnd };
}
