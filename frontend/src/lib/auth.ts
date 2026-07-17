import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { AuthSession, User } from './types';

/**
 * 인증 스토어. access 토큰은 XSS 노출을 줄이기 위해 **메모리에만** 둔다 (persist 제외).
 * 새로고침 시엔 RequireAuth가 httpOnly 쿠키로 silent refresh하여 복원한다.
 * user는 UX용으로만 persist (권한의 진실은 항상 서버).
 */
interface AuthState {
  accessToken: string | null;
  user: User | null;
  setSession: (session: AuthSession) => void;
  setAccessToken: (token: string) => void;
  clear: () => void;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      accessToken: null,
      user: null,
      setSession: ({ user, accessToken }) => set({ user, accessToken }),
      setAccessToken: (token) => set({ accessToken: token }),
      clear: () => set({ accessToken: null, user: null }),
    }),
    {
      name: 'linenb-auth',
      partialize: (state) => ({ user: state.user }),
    },
  ),
);

export const authStore = {
  getAccessToken: () => useAuthStore.getState().accessToken,
  setAccessToken: (token: string) => useAuthStore.getState().setAccessToken(token),
  clear: () => useAuthStore.getState().clear(),
};
