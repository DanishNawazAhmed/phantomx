import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext.jsx';
import { Loading } from './ui.jsx';

export function RequireAuth({ children }) {
  const { status } = useAuth();
  const location = useLocation();
  if (status === 'loading') return <Loading label="Restoring session…" className="min-h-full" />;
  if (status !== 'authenticated') {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }
  return children;
}

export function AnonymousOnly({ children }) {
  const { status } = useAuth();
  if (status === 'loading') return <Loading label="Restoring session…" className="min-h-full" />;
  if (status === 'authenticated') return <Navigate to="/" replace />;
  return children;
}
