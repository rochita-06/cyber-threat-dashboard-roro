import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Eye, EyeOff, ShieldCheck, Radar, Activity, Globe } from 'lucide-react';
import { GoogleButton } from '../../components/auth/GoogleButton';

export default function LoginPage() {
  const navigate = useNavigate();
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [formData, setFormData] = useState({ email: '', password: '', rememberMe: false });

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value, type, checked } = e.target;
    setFormData(prev => ({ ...prev, [name]: type === 'checkbox' ? checked : value }));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setTimeout(() => {
      setLoading(false);
      localStorage.setItem('isLoggedIn', 'true');
      navigate('/');
    }, 1200);
  };

  return (
    <div className="flex min-h-screen w-full">
      {/* Left — brand panel */}
      <div className="relative hidden w-1/2 overflow-hidden bg-gradient-to-br from-slate-900 via-blue-900 to-slate-800 lg:flex">
        {/* decorative grid + glows */}
        <div className="absolute inset-0 bg-[radial-gradient(circle_at_30%_20%,rgba(59,110,246,0.25),transparent_55%)]" />
        <span className="absolute -left-16 bottom-10 h-72 w-72 rounded-full bg-blue-500/20 blur-3xl" />
        <span className="absolute right-10 top-10 h-40 w-40 rounded-full bg-indigo-400/20 blur-2xl" />

        <div className="relative z-10 flex flex-col justify-between p-12 text-white">
          <div className="flex items-center gap-3">
            <div className="grid h-11 w-11 place-content-center rounded-xl bg-white/10 backdrop-blur">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <span className="text-lg font-bold tracking-tight">ThreatLens</span>
          </div>

          <div className="max-w-md">
            <h2 className="text-3xl font-bold leading-tight">
              Centralised Cyber Threat Intelligence
            </h2>
            <p className="mt-3 text-white/70">
              Aggregate, normalise and prioritise threat feeds into one real-time,
              India-focused intelligence hub.
            </p>

            <div className="mt-8 space-y-4">
              {[
                { Icon: Globe, text: 'Multi-source feed aggregation' },
                { Icon: Radar, text: 'AI-driven threat prioritisation' },
                { Icon: Activity, text: 'Real-time alerting & correlation' },
              ].map(({ Icon, text }) => (
                <div key={text} className="flex items-center gap-3">
                  <div className="grid h-9 w-9 place-content-center rounded-lg bg-white/10">
                    <Icon className="h-4.5 w-4.5" />
                  </div>
                  <span className="text-sm text-white/85">{text}</span>
                </div>
              ))}
            </div>
          </div>

          <p className="text-xs text-white/50">© 2026 ThreatLens · CTI Platform</p>
        </div>
      </div>

      {/* Right — form */}
      <div className="flex w-full items-center justify-center bg-background p-6 lg:w-1/2">
        <div className="w-full max-w-md">
          {/* mobile brand */}
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <div className="grid h-10 w-10 place-content-center rounded-xl bg-gradient-to-br from-primary to-blue-700">
              <ShieldCheck className="h-5 w-5 text-white" />
            </div>
            <span className="text-lg font-bold tracking-tight text-foreground">ThreatLens</span>
          </div>

          <div className="mb-6">
            <h1 className="text-2xl font-bold tracking-tight text-foreground">Welcome back</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Sign in to access the threat intelligence dashboard
            </p>
          </div>

          <div className="mb-5">
            <GoogleButton text="Sign in with Google" />
          </div>

          <div className="relative my-5">
            <div className="absolute inset-0 flex items-center">
              <span className="w-full border-t border-border" />
            </div>
            <div className="relative flex justify-center text-xs uppercase">
              <span className="bg-background px-3 font-medium text-muted-foreground">Or email login</span>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-sm font-medium text-foreground">Email address</label>
              <input
                type="email"
                name="email"
                value={formData.email}
                onChange={handleInputChange}
                placeholder="you@example.com"
                required
                className="h-11 w-full rounded-lg border border-border bg-background px-4 text-sm outline-none transition-colors focus:border-primary focus:ring-2 focus:ring-primary/20"
              />
            </div>

            <div>
              <div className="mb-1.5 flex items-center justify-between">
                <label className="block text-sm font-medium text-foreground">Password</label>
                <button type="button" className="text-xs font-medium text-primary hover:underline">
                  Forgot?
                </button>
              </div>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  name="password"
                  value={formData.password}
                  onChange={handleInputChange}
                  placeholder="••••••••"
                  required
                  className="h-11 w-full rounded-lg border border-border bg-background px-4 pr-11 text-sm outline-none transition-colors focus:border-primary focus:ring-2 focus:ring-primary/20"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(s => !s)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff className="h-4.5 w-4.5" /> : <Eye className="h-4.5 w-4.5" />}
                </button>
              </div>
            </div>

            <label className="flex items-center gap-2 text-sm text-muted-foreground">
              <input
                type="checkbox"
                name="rememberMe"
                checked={formData.rememberMe}
                onChange={handleInputChange}
                className="h-4 w-4 rounded border-border text-primary"
              />
              Remember me on this device
            </label>

            <button
              type="submit"
              disabled={loading}
              className="flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-primary text-sm font-semibold text-primary-foreground shadow-sm transition-all hover:bg-primary/90 active:scale-[0.99] disabled:opacity-60"
            >
              {loading ? (
                <>
                  <svg className="h-4 w-4 animate-spin" viewBox="0 0 24 24" fill="none">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
                  </svg>
                  Verifying…
                </>
              ) : 'Sign in'}
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-muted-foreground">
            New here?{' '}
            <button
              onClick={() => navigate('/signup')}
              className="font-semibold text-primary hover:underline"
            >
              Create an account
            </button>
          </p>
        </div>
      </div>
    </div>
  );
}
