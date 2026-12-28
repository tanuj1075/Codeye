import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { AlertCircle, ArrowRight, Eye, EyeOff } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { getErrorMessage } from '../api/client';
import { CodeEyeMark } from '../components/ObsidianUI';

const loginSchema = z.object({
  email: z.string().email('Enter a valid analyst email address.'),
  password: z.string().min(1, 'Password is required.'),
});

type LoginForm = z.infer<typeof loginSchema>;

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [showPassword, setShowPassword] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: 'admin@codeeye.local', password: '' },
  });

  const onSubmit = async (values: LoginForm) => {
    setErrorBanner(null);
    setSubmitting(true);
    try {
      const u = await login(values.email, values.password);
      if (!u.onboarding_completed) {
        navigate('/onboarding');
      } else {
        navigate('/overview');
      }
    } catch (err) {
      setErrorBanner(getErrorMessage(err, 'Invalid analyst credentials.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-background text-text-primary">
      {/* Left Editorial & Fingerprint Artwork Panel */}
      <section className="lg:col-span-7 bg-surface-secondary border-b lg:border-b-0 lg:border-r border-outline relative overflow-hidden flex flex-col justify-between p-gutter-lg sm:p-gutter-xl tech-grid">
        <div className="relative z-10 flex items-center justify-between">
          <div className="flex items-center gap-gutter-sm">
            <CodeEyeMark size={32} />
            <span className="font-headline text-headline-md tracking-tight text-text-primary">CODEEYE</span>
          </div>
          <span className="font-mono text-mono-sm px-2 py-0.5 rounded-xs bg-surface border border-outline text-text-secondary">
            BUILD 2026.12 · DEMO
          </span>
        </div>

        {/* Central Abstract Eye + Fingerprint Geometric Artwork */}
        <div className="relative z-10 my-section flex flex-col gap-gutter-lg max-w-xl">
          <div className="w-44 h-44 sm:w-48 sm:h-48 relative flex items-center justify-center">
            <svg viewBox="0 0 200 200" className="w-full h-full" fill="none" aria-hidden="true">
              <circle cx="100" cy="100" r="88" stroke="#29332C" strokeWidth="1" strokeDasharray="4 6" />
              <circle cx="100" cy="100" r="70" stroke="#29332C" strokeWidth="1.2" strokeDasharray="28 10" />
              <path
                d="M22 100C45 58 72 42 100 42C128 42 155 58 178 100C155 142 128 158 100 158C72 158 45 142 22 100Z"
                stroke="#68736B"
                strokeWidth="1.2"
              />
              <path
                d="M52 100C52 73.5 73.5 52 100 52C126.5 52 148 73.5 148 100"
                stroke="#79C9A9"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeDasharray="18 8"
              />
              <path
                d="M64 100C64 80.1 80.1 64 100 64C119.9 64 136 80.1 136 100C136 119.9 119.9 136 100 136"
                stroke="#9AA49C"
                strokeWidth="1.5"
                strokeLinecap="round"
                strokeDasharray="24 7"
              />
              <path
                d="M76 100C76 86.7 86.7 76 100 76C113.3 76 124 86.7 124 100C124 113.3 113.3 124 100 124C91.5 124 84 119.6 79.8 113"
                stroke="#F3F5EF"
                strokeWidth="1.5"
                strokeLinecap="round"
              />
              <circle cx="100" cy="100" r="9" fill="#C5F477" />
              <line x1="100" y1="8" x2="100" y2="26" stroke="#29332C" strokeWidth="1" />
              <line x1="100" y1="174" x2="100" y2="192" stroke="#29332C" strokeWidth="1" />
            </svg>
          </div>
          <div className="flex flex-col gap-gutter-md">
            <p className="font-label text-label-sm uppercase text-primary tracking-widest">
              OBSIDIAN FORENSIC INTELLIGENCE
            </p>
            <h1 className="font-headline text-display-lg-mobile lg:text-display-lg text-text-primary">
              SEE THE CHANGE. UNDERSTAND THE BEHAVIOUR.
            </h1>
            <p className="font-body text-body-lg text-text-secondary max-w-prose">
              Digital forensics and software behaviour correlation workstation. Inspect binary drift, trace persistence vectors, and investigate security events without executing untrusted payloads.
            </p>
          </div>
        </div>

        <div className="relative z-10 flex flex-wrap items-center justify-between gap-gutter-md pt-gutter-lg border-t border-outline">
          <span className="font-mono text-mono-sm text-text-secondary">SESSION INTEGRITY · SHA-256 VERIFIED</span>
          <span className="font-mono text-mono-sm text-text-secondary">MSBTE TOPIC 18 · LOCAL WORKSTATION</span>
        </div>
      </section>

      {/* Right Authentication Panel */}
      <section className="lg:col-span-5 bg-background flex flex-col justify-center px-gutter-lg py-section sm:px-gutter-xl">
        <div className="w-full max-w-md mx-auto flex flex-col gap-gutter-lg">
          <div className="flex flex-col gap-gutter-xs">
            <h2 className="font-headline text-headline-lg text-text-primary">Welcome back</h2>
            <p className="font-body text-body-md text-text-secondary">
              Authenticate to access your forensic investigation workspace.
            </p>
          </div>

          <div className="flex items-center justify-between px-gutter-md py-gutter-sm rounded-sm bg-surface border border-outline">
            <div className="flex items-center gap-gutter-sm">
              <span className="w-2 h-2 rounded-full bg-secondary" aria-hidden="true" />
              <span className="font-label text-label-sm text-text-primary">Authentication gateway ready</span>
            </div>
            <span className="font-mono text-mono-sm text-secondary">JWT · HS256</span>
          </div>

          {errorBanner && (
            <div
              role="alert"
              className="px-gutter-md py-gutter-sm rounded-sm bg-critical-tint border border-critical/40 flex items-start gap-gutter-sm"
            >
              <AlertCircle className="w-4 h-4 text-critical mt-0.5 shrink-0" />
              <div className="flex flex-col gap-0.5">
                <span className="font-label text-label-lg text-on-critical-tint">Authentication failed</span>
                <span className="font-body text-body-md text-text-secondary">{errorBanner}</span>
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit(onSubmit)} className="flex flex-col gap-gutter-md" noValidate>
            <label className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-text-primary">Analyst email</span>
              <input
                type="email"
                {...register('email')}
                placeholder="admin@codeeye.local"
                className="w-full rounded-sm bg-surface border border-outline px-gutter-md py-gutter-sm text-body-md font-body text-text-primary placeholder:text-text-muted focus:border-primary focus:ring-1 focus:ring-primary focus:outline-none"
              />
              {errors.email && <span className="text-mono-sm font-mono text-critical">{errors.email.message}</span>}
            </label>

            <label className="flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between">
                <span className="font-label text-label-lg text-text-primary">Password</span>
                <button
                  type="button"
                  onClick={() => {
                    setValue('email', 'admin@codeeye.local');
                    setValue('password', 'CodeEye@123');
                  }}
                  className="font-label text-label-sm text-secondary hover:text-primary"
                >
                  Fill Demo Admin
                </button>
              </div>
              <div className="relative flex items-center">
                <input
                  type={showPassword ? 'text' : 'password'}
                  {...register('password')}
                  placeholder="Enter password"
                  autoComplete="current-password"
                  className="w-full rounded-sm bg-surface border border-outline pl-gutter-md pr-10 py-gutter-sm text-body-md font-mono text-text-primary placeholder:text-text-muted focus:border-primary focus:ring-1 focus:ring-primary focus:outline-none"
                />
                <button
                  type="button"
                  aria-label="Toggle password visibility"
                  onClick={() => setShowPassword((s) => !s)}
                  className="absolute right-3 text-text-secondary hover:text-text-primary"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {errors.password && (
                <span className="text-mono-sm font-mono text-critical">{errors.password.message}</span>
              )}
            </label>

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2.5 rounded-sm bg-primary text-on-primary font-label text-label-lg hover:opacity-90 disabled:opacity-50 transition-opacity"
            >
              <span>{submitting ? 'Authenticating...' : 'Sign in to Workspace'}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>

          {/* Demo Role Quick-Reference */}
          <div className="p-3 rounded-sm bg-surface border border-outline flex flex-col gap-1.5">
            <span className="font-mono text-mono-sm text-secondary uppercase">Initial Seeded Accounts (DEMO)</span>
            <div className="grid grid-cols-1 gap-1 font-mono text-mono-sm text-text-secondary">
              <button
                type="button"
                onClick={() => {
                  setValue('email', 'admin@codeeye.local');
                  setValue('password', 'CodeEye@123');
                }}
                className="text-left hover:text-primary"
              >
                Admin: admin@codeeye.local / CodeEye@123
              </button>
              <button
                type="button"
                onClick={() => {
                  setValue('email', 'analyst@codeeye.local');
                  setValue('password', 'Analyst@123');
                }}
                className="text-left hover:text-primary"
              >
                Analyst: analyst@codeeye.local / Analyst@123
              </button>
              <button
                type="button"
                onClick={() => {
                  setValue('email', 'viewer@codeeye.local');
                  setValue('password', 'Viewer@123');
                }}
                className="text-left hover:text-primary"
              >
                Viewer: viewer@codeeye.local / Viewer@123
              </button>
            </div>
          </div>
        </div>
      </section>
    </main>
  );
};
