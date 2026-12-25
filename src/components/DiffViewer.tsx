interface DiffViewerProps {
  diff: string;
  maxHeightClass?: string;
}

export function DiffViewer({ diff, maxHeightClass = 'max-h-[320px]' }: DiffViewerProps) {
  const lines = diff.split(/\r?\n/);

  return (
    <div
      className={`overflow-auto ${maxHeightClass} rounded-md border border-slate-200 dark:border-[#222B36] bg-white dark:bg-[#0D1117] font-mono text-[12px] leading-5`}
    >
      {lines.map((line, i) => {
        const isAdd = line.startsWith('+') && !line.startsWith('+++');
        const isDel = line.startsWith('-') && !line.startsWith('---');
        const isHunk = line.startsWith('@@') || line.startsWith('---') || line.startsWith('+++');

        return (
          <div
            key={i}
            className={`px-3 whitespace-pre ${
              isAdd
                ? 'bg-emerald-500/12 text-emerald-800 dark:text-emerald-300'
                : isDel
                  ? 'bg-red-500/12 text-red-800 dark:text-red-300'
                  : isHunk
                    ? 'bg-slate-100 dark:bg-[#161D26] text-slate-600 dark:text-[#8A96A6] font-medium'
                    : 'text-slate-700 dark:text-[#C9D1D9]'
            }`}
          >
            {line || ' '}
          </div>
        );
      })}
    </div>
  );
}
