import type { Auth } from 'firebase/auth';
import { collection, getDocs, type Firestore } from 'firebase/firestore';
import type { WatchtowerClient } from '@watchtower/sdk';

export interface CourseItem {
  courseId: string;
  videoId: string;
  title: string;
  durationSeconds: number;
}

export const FALLBACK_COURSES: readonly CourseItem[] = [
  {
    courseId: 'course42',
    videoId: 'video1',
    title: 'Web Security Fundamentals',
    durationSeconds: 180,
  },
  {
    courseId: 'course42',
    videoId: 'video2',
    title: 'Session & Token Hardening',
    durationSeconds: 240,
  },
  {
    courseId: 'course99',
    videoId: 'video1',
    title: 'Detecting Automated Scraping',
    durationSeconds: 120,
  },
];

export async function loadCourseCatalog(firestore: Firestore): Promise<CourseItem[]> {
  try {
    const snap = await getDocs(collection(firestore, 'courses'));
    if (!snap.empty) {
      return snap.docs.map((d) => d.data() as CourseItem);
    }
  } catch {
    // Fallback to static course catalog if Firestore rules or emulator are unavailable
  }
  return [...FALLBACK_COURSES];
}

export async function requestCourseSegment(input: {
  contentServerUrl: string;
  auth: Auth;
  wtClient: WatchtowerClient;
  courseId: string;
  videoId: string;
  segmentNumber: number;
}): Promise<number> {
  const user = input.auth.currentUser;
  const token = user ? await user.getIdToken() : '';
  const res = await fetch(
    `${input.contentServerUrl.replace(/\/$/, '')}/courses/${encodeURIComponent(input.courseId)}/videos/${encodeURIComponent(input.videoId)}/segments/${String(input.segmentNumber)}`,
    {
      headers: {
        authorization: `Bearer ${token}`,
        'x-session-id': input.wtClient.sessionId,
        'x-device-id': input.wtClient.deviceId,
      },
    },
  );
  if (!res.ok) {
    throw new Error(`Segment request failed (${String(res.status)})`);
  }
  const buf = await res.arrayBuffer();
  return buf.byteLength;
}
