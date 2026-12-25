import { Check, Copy, Search, WrapText } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { copyToClipboard } from '../utils/format';

interface CodeViewerProps {
  content: string;
  fileName?: string;
  maxHeightClass?: string;
  stripExistingNumbers?: boolean;
  defaultWrap?: boolean;
}

export function CodeViewer({
  content,
  fileName,
  maxHeightClass = 'max-h-[540px]',
  stripExistingNumbers = false,
  defaultWrap,
}: CodeViewerProps) {
  const shouldAutoWrap =
    defaultWrap ?? /\.(md|mdx|txt)$/i.test(fileName ?? '');
  const [copied, setCopied] = useState(false);
  const [wrapLines, setWrapLines] = useState(shouldAutoWrap);
  const [lineFilter, setLineFilter] = useState('');

  useEffect(() => {
    setWrapLines(defaultWrap ?? /\.(md|mdx|txt)$/i.test(fileName ?? ''));
  }, [fileName, defaultWrap]);

  const lines = useMemo(() => {
    const rawLines = content.split(/\r?\n/);
    return rawLines.map((line, idx) => {
      let display = line;
      let lineNumber = idx + 1;
      if (stripExistingNumbers) {
        const m = line.match(/^\s*(\d+)\s\|\s?(.*)$/);
        if (m) {
          lineNumber = Number(m[1]);
          display = m[2];
        }
      }
      return { lineNumber, display };
    });
  }, [content, stripExistingNumbers]);

  const query = lineFilter.trim().toLowerCase();
  const visibleLines = useMemo(() => {
    if (!query) return lines;
    return lines.filter((l) => l.display.toLowerCase().includes(query));
  }, [lines, query]);

  const handleCopy = async () => {
    const ok = await copyToClipboard(content);
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  };

  return (
    <div className="flex flex-col border border-slate-200 dark:border-[#222B36] rounded-lg overflow-hidden bg-white dark:bg-[#0D1117]">
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-slate-200 dark:border-[#222B36] bg-slate-50 dark:bg-[#131820]">
        <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-[#8A96A6] min-w-0">
          {fileName && (
            <span className="font-mono font-medium text-slate-900 dark:text-[#E6EDF3] truncate max-w-[260px]">
              {fileName}
            </span>
          )}
          <span aria-hidden="true">·</span>
          <span className="font-mono tabular-nums whitespace-nowrap">
            {query ? `${visibleLines.length}/${lines.length}` : lines.length} lines
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={lineFilter}
              onChange={(e) => setLineFilter(e.target.value)}
              placeholder="Filter lines"
              aria-label="Filter code lines"
              className="pl-7 pr-2 py-1 text-xs font-mono rounded border border-slate-200 dark:border-[#2A3441] bg-white dark:bg-[#0D1117] text-slate-900 dark:text-[#E6EDF3] placeholder:text-slate-400 focus:outline-none focus:ring-1 focus:ring-emerald-600 w-32 sm:w-40"
            />
          </div>
          <button
            type="button"
            onClick={() => setWrapLines((w) => !w)}
            title="Toggle line wrap"
            aria-label="Toggle line wrap"
            className={`inline-flex items-center gap-1 px-2 py-1 text-xs rounded border transition-colors whitespace-nowrap shrink-0 ${
              wrapLines
                ? 'border-emerald-600 text-emerald-700 dark:text-emerald-400 bg-emerald-500/10'
                : 'border-slate-200 dark:border-[#2A3441] text-slate-600 dark:text-[#8A96A6] hover:text-slate-900 dark:hover:text-[#E6EDF3]'
            }`}
          >
            <WrapText className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={handleCopy}
            aria-label="Copy content"
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded border border-slate-200 dark:border-[#2A3441] text-slate-700 dark:text-[#C9D1D9] hover:bg-slate-100 dark:hover:bg-[#1C232D] transition-colors whitespace-nowrap shrink-0"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      </div>

      <div className={`overflow-auto ${maxHeightClass} font-mono text-[12.5px] leading-5`}>
        {visibleLines.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 dark:text-[#8A96A6]">
            No lines match "{lineFilter}".
          </div>
        ) : (
          <table className="w-full border-collapse">
            <tbody>
              {visibleLines.map((row, i) => {
                const isRedacted = row.display.includes('[REDACTED]') || row.display.includes('[REDACTED BY MINTGATE]');
                const isAgentHeader = row.display.startsWith('[AGENT CONTEXT AUTO-INJECTED:');
                return (
                  <tr
                    key={`${row.lineNumber}-${i}`}
                    className={
                      isRedacted
                        ? 'bg-sky-500/10'
                        : isAgentHeader
                          ? 'bg-emerald-500/10'
                          : 'hover:bg-slate-50 dark:hover:bg-[#131922]'
                    }
                  >
                    <td className="select-none text-right pr-3 pl-3 py-0 text-slate-400 dark:text-[#546170] tabular-nums w-12 align-top border-r border-slate-100 dark:border-[#1B222C]">
                      {row.lineNumber}
                    </td>
                    <td
                      className={`pl-3 pr-4 py-0 text-slate-800 dark:text-[#DCE3EC] ${
                        wrapLines ? 'whitespace-pre-wrap break-words' : 'whitespace-pre'
                      }`}
                    >
                      {row.display || ' '}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
