import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { GoogleButton } from "../../components/auth/GoogleButton";

export default function LoginPage() {
  const navigate = useNavigate();
  const [formData, setFormData] = useState({ email: '', password: '' });
  const [loading, setLoading] = useState(false);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFormData({ ...formData, [e.target.name]: e.target.value });
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setTimeout(() => {
      setLoading(false);
      localStorage.setItem("isLoggedIn", "true");  // ← auth flag
      navigate('/');
    }, 1500);
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 px-4">
      <div className="w-full max-w-md space-y-8 rounded-2xl bg-white p-8 shadow-xl border border-slate-100">
        <div className="text-center">
          <h2 className="text-3xl font-bold text-slate-900 tracking-tight">Welcome back</h2>
          <p className="mt-2 text-sm text-slate-600 font-medium">
            Enter your details to access the Threat Lens dashboard
          </p>
        </div>

        <div className="mt-8">
          <GoogleButton text="Sign in with Google" />
        </div>

        <div className="relative my-6">
          <div className="absolute inset-0 flex items-center">
            <span className="w-full border-t border-slate-200" />
          </div>
          <div className="relative flex justify-center text-xs uppercase">
            <span className="bg-white px-3 text-slate-400 font-medium">Or email login</span>
          </div>
        </div>

        <form className="space-y-4" onSubmit={handleSubmit}>
          <div>
            <label className="block text-sm font-semibold text-slate-700">Email</label>
            <input
              name="email" type="email" required
              value={formData.email} onChange={handleChange}
              placeholder="you@example.com"
              className="mt-1 block w-full rounded-lg border border-slate-300 px-4 py-2.5 focus:border-blue-500 focus:ring-2 focus:ring-blue-200 outline-none transition-all placeholder:text-slate-400 text-slate-900"
            />
          </div>
          <div>
            <div className="flex items-center justify-between">
              <label className="block text-sm font-semibold text-slate-700">Password</label>
              <button type="button" className="text-xs font-bold text-blue-600 hover:text-blue-500">Forgot?</button>
            </div>
            <input
              name="password" type="password" required
              value={formData.password} onChange={handleChange}
              placeholder="••••••••"
              className="mt-1 block w-full rounded-lg border border-slate-300 px-4 py-2.5 focus:border-blue-500 focus:ring-2 focus:ring-blue-200 outline-none transition-all placeholder:text-slate-400 text-slate-900"
            />
          </div>

          <button
            type="submit" disabled={loading}
            className="w-full rounded-lg bg-blue-600 py-3 text-sm font-bold text-white shadow-md hover:bg-blue-700 active:scale-[0.98] disabled:opacity-50 transition-all flex items-center justify-center gap-2"
          >
            {loading ? (
              <>
                <svg className="h-4 w-4 animate-spin text-white" viewBox="0 0 24 24">
                  <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
                  <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                </svg>
                Verifying...
              </>
            ) : "Sign In"}
          </button>
        </form>

        <p className="text-center text-sm text-slate-500">
          New here?{' '}
          <button onClick={() => navigate('/signup')} className="font-bold text-blue-600 hover:text-blue-500 transition-colors">
            Create an account
          </button>
        </p>
      </div>
    </div>
  );
}