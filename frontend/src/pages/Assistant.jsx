// Page 8: AI SOC Assistant (Gemini, Phase 6). Contract: architecture-and-contracts.md §4.5.
// Every message is rendered as plain text (whitespace-pre-wrap), never as HTML or markdown.
import { useEffect, useId, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Bot, Info, MessageSquareText, Send, Trash2, User } from 'lucide-react';
import { api } from '../services/api.js';
import { useApi } from '../hooks/useApi.js';
import {
  PageHeader, Card, Button, RiskBadge, AsyncView, EmptyState, ErrorState, Iso, Notice, Field, TextArea, ConfirmButton, cx
} from '../components/ui.jsx';
import { formatDate } from '../lib/format.js';
import { InvestigationSelect, validObjectId } from '../components/gemini/shared.jsx';

export const MESSAGE_MAX = 2000;
export const QUICK_PROMPTS = [
  'Summarise this incident',
  'Which IOCs are malicious?',
  'Explain the MITRE techniques',
  'What containment steps do you recommend?',
  'Is the sender authenticated?'
];

function MessageBubble({ m }) {
  const mine = m.role === 'user';
  if (!mine && m.status === 'unavailable') {
    return (
      <li className="flex items-start gap-2 rounded border border-line bg-panel-2/60 px-3 py-2 text-sm text-slate-400">
        <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div className="min-w-0">
          <p className="whitespace-pre-wrap break-words"><Iso fallback="">{m.content}</Iso></p>
          <p className="mt-1 text-xs text-slate-500">{formatDate(m.createdAt)}</p>
        </div>
      </li>
    );
  }
  const Icon = mine ? User : Bot;
  return (
    <li className={cx('flex gap-2', mine && 'flex-row-reverse')}>
      <span className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-line bg-panel-2" aria-hidden="true">
        <Icon className="h-4 w-4 text-slate-400" />
      </span>
      <div className={cx('min-w-0 max-w-[85%] rounded-lg border px-3 py-2 text-sm', mine ? 'border-info/40 bg-info/10 text-slate-100' : 'border-line bg-panel-2 text-slate-200')}>
        <p className="sr-only">{mine ? 'You said:' : 'Assistant answered:'}</p>
        <p className="whitespace-pre-wrap break-words"><Iso fallback="" data-testid="message-content">{m.content}</Iso></p>
        <p className="mt-1 text-xs text-slate-500">{mine ? 'You' : 'AI assistant (Gemini)'} · {formatDate(m.createdAt)}</p>
      </div>
    </li>
  );
}

function Chat({ investigationId }) {
  const inputId = useId();
  const listRef = useRef(null);
  const inv = useApi((signal) => api.getInvestigation(investigationId, { signal }), [investigationId]);
  const msgs = useApi((signal) => api.assistantMessages(investigationId, { signal }), [investigationId]);
  const [text, setText] = useState('');
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState(null);
  const [clearError, setClearError] = useState(null);

  const investigation = inv.data?.investigation;
  const noConsent = investigation?.externalLookupConsent === false;
  const messages = msgs.data?.messages ?? [];
  const trimmed = text.trim();
  const canSend = !sending && !noConsent && trimmed.length >= 1 && text.length <= MESSAGE_MAX;

  useEffect(() => {
    const el = listRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages.length]);

  const send = async (e) => {
    e?.preventDefault();
    if (!canSend) return;
    setSending(true);
    setSendError(null);
    try {
      const { userMessage, assistantMessage } = await api.askAssistant(investigationId, trimmed);
      msgs.setData((d) => ({ messages: [...(d?.messages ?? []), userMessage, assistantMessage].filter(Boolean) }));
      setText('');
    } catch (err) {
      setSendError(err);
    } finally {
      setSending(false);
    }
  };

  const clear = async () => {
    setClearError(null);
    try {
      await api.clearAssistant(investigationId);
      msgs.setData({ messages: [] });
    } catch (err) {
      setClearError(err);
    }
  };

  if (inv.error && !inv.data) {
    return <ErrorState error={inv.error} onRetry={inv.reload} title={inv.error.status === 404 ? 'Investigation not found' : 'Could not load the investigation'} />;
  }

  return (
    <Card
      title={investigation ? `Chat · ${investigation.incidentId}` : 'Chat'}
      actions={
        <>
          {investigation && <RiskBadge level={investigation.riskLevel} score={investigation.riskScore} />}
          {messages.length > 0 && (
            <ConfirmButton icon={Trash2} confirmLabel="Clear history" onConfirm={clear}>Clear</ConfirmButton>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        {investigation && (
          <p className="text-xs text-slate-500">
            <span className="text-slate-300"><Iso fallback="(no subject)">{investigation.email?.subject}</Iso></span> ·{' '}
            <Link to={`/investigations/${investigationId}`} className="text-info hover:underline">Open investigation</Link>
          </p>
        )}
        {noConsent && (
          <Notice tone="moderate" role="status">
            AI answers are disabled for this investigation: it was created without consent for external processing, so no evidence is sent to Google Gemini.
          </Notice>
        )}
        {clearError && <ErrorState error={clearError} title="Could not clear the history" />}

        <AsyncView
          loading={msgs.loading}
          error={msgs.error}
          data={msgs.data}
          onRetry={msgs.reload}
          isEmpty={(d) => !d.messages?.length}
          empty={
            <EmptyState icon={MessageSquareText} title="No messages yet">
              Ask about this investigation&apos;s evidence, or start with one of the suggestions below.
            </EmptyState>
          }
        >
          {(d) => (
            <ol ref={listRef} aria-label="Conversation" className="flex max-h-[28rem] flex-col gap-3 overflow-y-auto pr-1">
              {d.messages.map((m) => <MessageBubble key={m.id} m={m} />)}
            </ol>
          )}
        </AsyncView>

        <div className="flex flex-wrap gap-2" role="group" aria-label="Suggested questions">
          {QUICK_PROMPTS.map((p) => (
            <Button key={p} size="sm" variant="ghost" className="border-line" disabled={noConsent || sending} onClick={() => setText(p)}>
              {p}
            </Button>
          ))}
        </div>

        <form onSubmit={send} className="flex flex-col gap-2">
          <Field
            id={inputId}
            label="Your question"
            error={sendError ? (sendError.status === 429 ? 'Too many questions. Wait a few minutes and try again.' : sendError.message) : undefined}
          >
            <TextArea
              id={inputId}
              rows={3}
              value={text}
              maxLength={MESSAGE_MAX}
              disabled={noConsent}
              placeholder={noConsent ? 'AI answers are disabled for this investigation' : 'Ask about the evidence (Ctrl+Enter to send)'}
              className="font-sans"
              onChange={(e) => setText(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) send(e); }}
              aria-describedby={`${inputId}-count`}
            />
          </Field>
          <div className="flex items-center justify-between gap-3">
            <span id={`${inputId}-count`} className={cx('text-xs', text.length >= MESSAGE_MAX ? 'text-amber-300' : 'text-slate-500')}>
              {text.length} / {MESSAGE_MAX}
            </span>
            <Button type="submit" variant="primary" icon={Send} loading={sending} disabled={!canSend}>Send</Button>
          </div>
        </form>
        <p className="text-xs text-slate-500">
          Answers come from Google Gemini and use only this investigation&apos;s stored evidence. They are suggestions, not verified facts, and the assistant never takes actions such as blocking or quarantining.
        </p>
      </div>
    </Card>
  );
}

export default function Assistant() {
  const [params, setParams] = useSearchParams();
  const raw = params.get('investigationId');
  const investigationId = validObjectId(raw);
  const select = (id) => setParams(id ? { investigationId: id } : {}, { replace: true });

  return (
    <>
      <PageHeader title="AI SOC Assistant" description="Ask questions about one investigation. Answers are grounded in its evidence." />
      <div className="flex flex-col gap-6">
        <Card>
          <InvestigationSelect value={investigationId} onChange={select} />
          {raw && !investigationId && <Notice tone="moderate" className="mt-3">The investigation id in the link is not valid. Choose one from the list.</Notice>}
        </Card>
        {investigationId
          ? <Chat key={investigationId} investigationId={investigationId} />
          : <EmptyState icon={Bot} title="Choose an investigation">Pick an investigation above to see its chat history and ask questions.</EmptyState>}
      </div>
    </>
  );
}
