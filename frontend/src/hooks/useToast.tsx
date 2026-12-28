import React, { createContext, useCallback, useContext, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';
import type { ToastMessage } from '../types';

interface ToastContextValue {
  pushToast: (msg: Omit<ToastMessage, 'id'>) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const pushToast = useCallback((msg: Omit<ToastMessage, 'id'>) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev, { ...msg, id }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  }, []);

  const remove = (id: string) => setToasts((prev) => prev.filter((t) => t.id !== id));

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none">
        {toasts.map((t) => {
          const border =
            t.type === 'error'
              ? 'border-critical/50 bg-critical-tint text-on-critical-tint'
              : t.type === 'warning'
              ? 'border-warning/50 bg-warning-tint text-on-warning-tint'
              : t.type === 'success'
              ? 'border-primary/40 bg-surface-elevated text-text-primary'
              : 'border-secondary/40 bg-surface-elevated text-text-primary';

          return (
            <div
              key={t.id}
              role="status"
              className={`pointer-events-auto border rounded-sm px-4 py-3 shadow-xl flex items-start gap-3 ${border}`}
            >
              {t.type === 'error' ? (
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-critical" />
              ) : t.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-primary" />
              ) : (
                <Info className="w-4 h-4 shrink-0 mt-0.5 text-secondary" />
              )}
              <div className="flex-1 min-w-0">
                <p className="font-label text-label-lg">{t.title}</p>
                {t.detail && <p className="text-body-md text-text-secondary mt-0.5">{t.detail}</p>}
              </div>
              <button
                type="button"
                aria-label="Dismiss notification"
                onClick={() => remove(t.id)}
                className="text-text-secondary hover:text-text-primary"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside ToastProvider');
  return ctx;
}
