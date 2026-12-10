import { initializeApp, type FirebaseApp, type FirebaseOptions } from 'firebase/app';
import { connectAuthEmulator, getAuth, type Auth } from 'firebase/auth';
import { connectFirestoreEmulator, getFirestore, type Firestore } from 'firebase/firestore';

export interface DemoFirebaseConfig {
  firebaseOptions: FirebaseOptions;
  authEmulatorHost?: string;
  firestoreEmulatorHost?: string;
}

export function initDemoFirebase(config: DemoFirebaseConfig): {
  app: FirebaseApp;
  auth: Auth;
  firestore: Firestore;
} {
  const app = initializeApp(config.firebaseOptions);
  const auth = getAuth(app);
  const firestore = getFirestore(app);

  if (config.authEmulatorHost) {
    const url = config.authEmulatorHost.startsWith('http')
      ? config.authEmulatorHost
      : `http://${config.authEmulatorHost}`;
    connectAuthEmulator(auth, url, { disableWarnings: true });
  }

  if (config.firestoreEmulatorHost) {
    const [host, portStr] = config.firestoreEmulatorHost.split(':');
    const port = portStr ? Number.parseInt(portStr, 10) : 8080;
    if (host) {
      connectFirestoreEmulator(firestore, host, port);
    }
  }

  return { app, auth, firestore };
}
