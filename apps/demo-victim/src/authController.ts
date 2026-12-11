import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  updateProfile,
  type Auth,
  type User,
  type UserCredential,
} from 'firebase/auth';
import { WatchtowerClient } from '@watchtower/sdk';

export interface DemoAuthController {
  signUp(email: string, password: string, preferredUid?: string): Promise<UserCredential>;
  signIn(email: string, password: string): Promise<UserCredential>;
  updateUserId(newUid: string): Promise<string>;
  logOut(): Promise<void>;
  getEffectiveUid(user: User | null): string | null;
  client: WatchtowerClient;
}

export interface DemoAuthControllerOptions {
  resolveExternalUid?: (email: string, firebaseUid?: string) => string | undefined;
  onResolvedUid?: (email: string, effectiveUid: string, firebaseUid: string) => void;
}

export function sanitizeUserId(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 32);
}

export function createDemoAuthController(
  auth: Auth,
  client: WatchtowerClient,
  options?: DemoAuthControllerOptions,
): DemoAuthController {
  let pendingUidForEmail: { email: string; uid: string } | null = null;

  const getEffectiveUid = (user: User | null): string | null => {
    if (!user) return null;
    const dn = user.displayName?.trim();
    if (dn && dn.length > 0) return dn;
    if (
      pendingUidForEmail &&
      user.email?.toLowerCase() === pendingUidForEmail.email.toLowerCase()
    ) {
      return pendingUidForEmail.uid;
    }
    if (user.email) {
      const mapped = options?.resolveExternalUid?.(user.email, user.uid);
      if (mapped) return mapped;
    }
    const byFirebase = options?.resolveExternalUid?.('', user.uid);
    return byFirebase ?? user.uid;
  };

  client.attachFirebaseAuth({
    get currentUser() {
      const uid = getEffectiveUid(auth.currentUser);
      return uid ? { uid } : null;
    },
    onAuthStateChanged(cb) {
      return auth.onAuthStateChanged((user) => {
        const uid = getEffectiveUid(user);
        cb(uid ? { uid } : null);
      });
    },
  });

  return {
    client,
    getEffectiveUid,
    async signUp(email: string, password: string, preferredUid?: string): Promise<UserCredential> {
      const emailPrefix = email.split('@')[0] ?? 'member';
      const chosenUid =
        sanitizeUserId(preferredUid || emailPrefix) || `user_${Date.now().toString(36)}`;
      pendingUidForEmail = { email, uid: chosenUid };
      try {
        const cred = await createUserWithEmailAndPassword(auth, email, password);
        await updateProfile(cred.user, { displayName: chosenUid });
        options?.onResolvedUid?.(email, chosenUid, cred.user.uid);
        client.identify(chosenUid);
        client.track('signup', { external_uid: chosenUid, status: 'ok' });
        await client.flush();
        return cred;
      } finally {
        pendingUidForEmail = null;
      }
    },
    async signIn(email: string, password: string): Promise<UserCredential> {
      const cred = await client.wrapFirebaseSignIn(
        (id, pwd) => signInWithEmailAndPassword(auth, id, pwd),
        email,
        password,
        (id) => options?.resolveExternalUid?.(id),
      );
      const effectiveUid = getEffectiveUid(cred.user) ?? cred.user.uid;
      options?.onResolvedUid?.(email, effectiveUid, cred.user.uid);
      client.identify(effectiveUid);
      await client.flush();
      return cred;
    },
    async updateUserId(newUid: string): Promise<string> {
      const user = auth.currentUser;
      if (!user) throw new Error('Must be signed in to update User ID');
      const cleanUid = sanitizeUserId(newUid);
      if (cleanUid.length < 2) {
        throw new Error('User ID must be at least 2 letters/numbers');
      }
      await updateProfile(user, { displayName: cleanUid });
      options?.onResolvedUid?.(user.email ?? '', cleanUid, user.uid);
      client.identify(cleanUid);
      client.track('resource_access', {
        external_uid: cleanUid,
        resource: 'account/profile',
        status: 'ok',
      });
      await client.flush();
      return cleanUid;
    },
    async logOut(): Promise<void> {
      await signOut(auth);
      await client.flush();
    },
  };
}
