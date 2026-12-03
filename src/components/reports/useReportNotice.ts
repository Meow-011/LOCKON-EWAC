/**
 * The archive page's notice: one at a time, gone after four seconds -- eight
 * when it carries a click action, so there is time to take it.
 */
import { useEffect, useRef, useState } from 'react';

export type ReportNotice = { show: boolean, message: string, type: 'success' | 'info' | 'error', onClickAction?: () => void };

export function useReportNotice() {
  const [notification, setNotification] = useState<ReportNotice>({ show: false, message: '', type: 'info' });
  // Timers were previously fired and forgotten, so a toast could land after the
  // page unmounted (React state update on an unmounted tree) or stack up when
  // notifications overlapped.
  const notificationTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (notificationTimer.current) clearTimeout(notificationTimer.current);
      notificationTimer.current = null;
    };
  }, []);

  const showNotification = (message: string, type: 'success' | 'info' | 'error' = 'success', onClickAction?: () => void) => {
    if (notificationTimer.current) clearTimeout(notificationTimer.current);
    setNotification({ show: true, message, type, onClickAction });
    notificationTimer.current = setTimeout(() => {
      notificationTimer.current = null;
      setNotification(prev => ({ ...prev, show: false }));
    }, onClickAction ? 8000 : 4000);
  };

  const dismissNotification = () => setNotification(prev => ({ ...prev, show: false }));

  return { notification, showNotification, dismissNotification };
}

export type ShowNotification = ReturnType<typeof useReportNotice>['showNotification'];
