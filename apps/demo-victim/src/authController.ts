import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  signOut,
  type Auth,
  type UserCredential,
} from 'firebase/auth';
import { WatchtowerClient } from '@watchtower/sdk';

export interface DemoAuthController {
  signUp(email: string, password: string): Promise<UserCredential>;
  signIn(email: string, password: string): Promise<UserCredential>;
  logOut(): Promise<void>;
  client: WatchtowerClient;
}

export function createDemoAuthController(auth: Auth, client: WatchtowerClient): DemoAuthController {
  client.attachFirebaseAuth({
    get currentUser() {
      return auth.currentUser ? { uid: auth.currentUser.uid } : null;
    },
    onAuthStateChanged(cb) {
      return auth.onAuthStateChanged((user) => {
        cb(user ? { uid: user.uid } : null);
      });
    },
  });

  return {
    client,
    async signUp(email: string, password: string): Promise<UserCredential> {
      const cred = await createUserWithEmailAndPassword(auth, email, password);
      client.identify(cred.user.uid);
      client.track('signup', { external_uid: cred.user.uid, status: 'ok' });
      await client.flush();
      return cred;
    },
    async signIn(email: string, password: string): Promise<UserCredential> {
      const cred = await client.wrapFirebaseSignIn(
        (id, pwd) => signInWithEmailAndPassword(auth, id, pwd),
        email,
        password,
      );
      await client.flush();
      return cred;
    },
    async logOut(): Promise<void> {
      await signOut(auth);
      await client.flush();
    },
  };
}
