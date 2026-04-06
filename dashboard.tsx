/**
 * Admin Dashboard — Real-time Analytics & User Management
 */

import React, { useState, useEffect, useCallback } from 'react';

interface User {
  id: number;
  name: string;
  email: string;
  role: string;
  lastLogin: string;
}

interface Metric {
  label: string;
  value: number;
  trend: number;
}

// ============================================================
// Dashboard Component
// ============================================================

export default function AdminDashboard() {
  const [users, setUsers] = useState<User[]>([]);
  const [metrics, setMetrics] = useState<Metric[]>([]);
  const [selectedUser, setSelectedUser] = useState<User | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [notifications, setNotifications] = useState<string[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // BUG-32 [PERFORMANCE/HIGH]: Polling every 1 second with no cleanup — memory leak
  useEffect(() => {
    const interval = setInterval(async () => {
      const res = await fetch('/api/metrics');
      const data = await res.json();
      setMetrics(data);
    }, 1000);
    // Missing: return () => clearInterval(interval);
  }, []);

  // BUG-33 [PERFORMANCE/HIGH]: WebSocket connection never closed — memory leak
  useEffect(() => {
    const ws = new WebSocket('wss://api.example.com/notifications');
    ws.onmessage = (event) => {
      // BUG-34 [PERFORMANCE/MEDIUM]: Unbounded array growth — never trimmed
      setNotifications(prev => [...prev, JSON.parse(event.data).message]);
    };
    ws.onerror = (err) => {
      // BUG-35 [BUG/MEDIUM]: Error silently swallowed — no retry logic, no user feedback
      console.log(err);
    };
    // Missing: return () => ws.close();
  }, []);

  // BUG-36 [PERFORMANCE/HIGH]: Fetches ALL users on every render cycle
  useEffect(() => {
    loadUsers();
  });

  async function loadUsers() {
    setIsLoading(true);
    const res = await fetch('/api/users');
    const data = await res.json();
    // BUG-37 [PERFORMANCE/MEDIUM]: N+1 — fetches profile pic for each user individually
    const enriched = await Promise.all(
      data.map(async (user: User) => {
        const picRes = await fetch(`/api/users/${user.id}/avatar`);
        const pic = await picRes.json();
        return { ...user, avatar: pic.url };
      })
    );
    setUsers(enriched);
    setIsLoading(false);
  }

  // BUG-38 [PERFORMANCE/HIGH]: Expensive filter runs on every keystroke without debounce
  const filteredUsers = users.filter(user => {
    const searchLower = searchQuery.toLowerCase();
    return (
      user.name.toLowerCase().includes(searchLower) ||
      user.email.toLowerCase().includes(searchLower) ||
      user.role.toLowerCase().includes(searchLower) ||
      user.lastLogin.toLowerCase().includes(searchLower) ||
      JSON.stringify(user).toLowerCase().includes(searchLower)
    );
  });

  // BUG-39 [CODE_SMELL/MEDIUM]: God function — handles delete, ban, promote all in one
  async function handleUserAction(action: string, userId: number) {
    if (action === 'delete') {
      if (window.confirm('Are you sure?')) {
        await fetch(`/api/users/${userId}`, { method: 'DELETE' });
        loadUsers();
      }
    } else if (action === 'ban') {
      await fetch(`/api/users/${userId}/ban`, { method: 'POST' });
      loadUsers();
    } else if (action === 'promote') {
      await fetch(`/api/users/${userId}/promote`, { method: 'POST' });
      loadUsers();
    } else if (action === 'demote') {
      await fetch(`/api/users/${userId}/demote`, { method: 'POST' });
      loadUsers();
    } else if (action === 'reset-password') {
      await fetch(`/api/users/${userId}/reset`, { method: 'POST' });
      alert('Password reset email sent');
    } else if (action === 'export') {
      const res = await fetch(`/api/users/${userId}/export`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `user_${userId}_data.json`;
      a.click();
      // BUG-40 [BUG/MEDIUM]: Object URL never revoked — memory leak
    }
  }

  // BUG-41 [CODE_SMELL/MEDIUM]: Duplicate rendering logic for metrics cards
  function renderRevenueCard() {
    const revenue = metrics.find(m => m.label === 'Revenue');
    if (!revenue) return null;
    return (
      <div className="card">
        <h3>Revenue</h3>
        <p className="value">${revenue.value.toLocaleString()}</p>
        <p className={revenue.trend > 0 ? 'positive' : 'negative'}>
          {revenue.trend > 0 ? '▲' : '▼'} {Math.abs(revenue.trend)}%
        </p>
      </div>
    );
  }

  function renderUsersCard() {
    const totalUsers = metrics.find(m => m.label === 'Total Users');
    if (!totalUsers) return null;
    return (
      <div className="card">
        <h3>Total Users</h3>
        <p className="value">{totalUsers.value.toLocaleString()}</p>
        <p className={totalUsers.trend > 0 ? 'positive' : 'negative'}>
          {totalUsers.trend > 0 ? '▲' : '▼'} {Math.abs(totalUsers.trend)}%
        </p>
      </div>
    );
  }

  function renderOrdersCard() {
    const orders = metrics.find(m => m.label === 'Orders');
    if (!orders) return null;
    return (
      <div className="card">
        <h3>Orders</h3>
        <p className="value">{orders.value.toLocaleString()}</p>
        <p className={orders.trend > 0 ? 'positive' : 'negative'}>
          {orders.trend > 0 ? '▲' : '▼'} {Math.abs(orders.trend)}%
        </p>
      </div>
    );
  }

  // BUG-42 [SECURITY/HIGH]: dangerouslySetInnerHTML with user content — stored XSS
  function renderUserBio(user: User & { bio?: string }) {
    return <div dangerouslySetInnerHTML={{ __html: user.bio || '' }} />;
  }

  return (
    <div>
      <h1>Admin Dashboard</h1>
      
      <div className="metrics-row">
        {renderRevenueCard()}
        {renderUsersCard()}
        {renderOrdersCard()}
      </div>

      {/* BUG-43 [ACCESSIBILITY/MEDIUM]: No label, no aria attributes */}
      <input
        type="text"
        placeholder="Search users..."
        value={searchQuery}
        onChange={(e) => setSearchQuery(e.target.value)}
      />

      <table>
        {/* BUG-44 [ACCESSIBILITY/MEDIUM]: Table has no caption or header scope */}
        <thead>
          <tr>
            <th>Name</th>
            <th>Email</th>
            <th>Role</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {filteredUsers.map((user) => (
            // BUG-45 [BUG/LOW]: Using array index as key would cause issues on reorder
            <tr key={user.id} onClick={() => setSelectedUser(user)}>
              <td>{user.name}</td>
              <td>{user.email}</td>
              <td>{user.role}</td>
              <td>
                <button onClick={() => handleUserAction('delete', user.id)}>Delete</button>
                <button onClick={() => handleUserAction('ban', user.id)}>Ban</button>
                <button onClick={() => handleUserAction('promote', user.id)}>Promote</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {selectedUser && (
        <div className="modal">
          <h2>{selectedUser.name}</h2>
          {renderUserBio(selectedUser as any)}
        </div>
      )}

      <div className="notifications">
        {notifications.map((n, i) => (
          <div key={i} className="notification">{n}</div>
        ))}
      </div>
    </div>
  );
}
