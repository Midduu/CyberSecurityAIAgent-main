import { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { LogOut, Menu, Shield, User as UserIcon, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const navLinkClass = ({ isActive }: { isActive: boolean }) =>
    `px-3.5 py-2 rounded-xl text-sm font-medium transition-colors ${
      isActive
        ? 'bg-[#E6EBFF] text-[#222D50] font-semibold'
        : 'text-[#5D688A] hover:text-[#222D50] hover:bg-[#E6EBFF]/50'
    }`;

  return (
    <header className="sticky top-0 z-30 bg-[#F0F2FA]/90 backdrop-blur-md border-b border-[#222D50]/5">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        {/* Brand Header matching CyberGuard AI screenshot */}
        <Link to={user ? '/dashboard' : '/'} className="flex items-center gap-3 group">
          <div className="w-10 h-10 rounded-2xl bg-[#E6EBFF] flex items-center justify-center shadow-sm group-hover:scale-105 transition-transform">
            <Shield className="w-5 h-5 text-[#222D50]" strokeWidth={2.2} />
          </div>
          <div>
            <div className="text-[15px] font-extrabold tracking-tight text-[#222D50] leading-tight">
              CYBERGUARD AI
            </div>
            <div className="text-[11px] font-medium text-[#6B7699] leading-tight">
              Intelligent Security Operations
            </div>
          </div>
        </Link>

        {/* Minimal Desktop Navigation */}
        <nav className="hidden md:flex items-center gap-1">
          {!user ? (
            <>
              <NavLink to="/" end className={navLinkClass}>
                Home
              </NavLink>
              <NavLink to="/about" className={navLinkClass}>
                About
              </NavLink>
              <NavLink to="/login" className={navLinkClass}>
                Log In
              </NavLink>
              <Link
                to="/signup"
                className="ml-2 px-4 py-2 rounded-xl bg-[#222D50] text-white text-sm font-semibold hover:bg-[#2d3b68] transition-colors shadow-sm"
              >
                Sign Up
              </Link>
            </>
          ) : (
            <>
              <NavLink to="/dashboard" className={navLinkClass}>
                Command Centre
              </NavLink>
              <NavLink to="/analytics" className={navLinkClass}>
                Analytics
              </NavLink>
              <NavLink to="/reports" className={navLinkClass}>
                Reports
              </NavLink>
              <NavLink to="/settings" className={navLinkClass}>
                Settings
              </NavLink>
              <NavLink to="/about" className={navLinkClass}>
                Architecture
              </NavLink>
            </>
          )}
        </nav>

        {/* Right User Controls */}
        {user && (
          <div className="hidden md:flex items-center gap-2.5">
            <Link
              to="/profile"
              className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-white border border-[#222D50]/10 text-xs font-semibold text-[#222D50] hover:bg-[#E6EBFF]/50 transition-colors"
            >
              <UserIcon className="w-3.5 h-3.5 text-[#5D688A]" />
              <span>{user.full_name.split(' ')[0]}</span>
            </Link>
            <button
              onClick={handleLogout}
              title="Log out"
              className="p-2 rounded-xl bg-white border border-[#222D50]/10 text-[#5D688A] hover:text-[#222D50] hover:bg-[#FCE7ED] transition-colors"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Mobile menu button */}
        <button
          onClick={() => setMenuOpen((prev) => !prev)}
          className="md:hidden p-2 rounded-xl bg-white border border-[#222D50]/10 text-[#222D50]"
          aria-label="Toggle Menu"
        >
          {menuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </div>

      {/* Mobile Dropdown */}
      {menuOpen && (
        <div className="md:hidden bg-white border-b border-[#222D50]/10 px-4 py-3 space-y-1.5">
          {!user ? (
            <>
              <NavLink to="/" end onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Home
              </NavLink>
              <NavLink to="/about" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                About CyberGuard AI
              </NavLink>
              <NavLink to="/login" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Log In
              </NavLink>
              <NavLink to="/signup" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-semibold bg-[#E6EBFF] text-[#222D50]">
                Sign Up
              </NavLink>
            </>
          ) : (
            <>
              <NavLink to="/dashboard" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Command Centre
              </NavLink>
              <NavLink to="/analytics" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Analytics
              </NavLink>
              <NavLink to="/reports" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Reports
              </NavLink>
              <NavLink to="/profile" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Profile
              </NavLink>
              <NavLink to="/settings" onClick={() => setMenuOpen(false)} className="block px-3 py-2 rounded-xl text-sm font-medium text-[#222D50]">
                Settings
              </NavLink>
              <button
                onClick={() => {
                  setMenuOpen(false);
                  handleLogout();
                }}
                className="w-full text-left px-3 py-2 rounded-xl text-sm font-medium text-rose-700 bg-[#FCE7ED]"
              >
                Log Out
              </button>
            </>
          )}
        </div>
      )}
    </header>
  );
}
