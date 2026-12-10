import { DEFAULT_DEMO_USERS, getDemoVictimName } from './index.js';

console.log(
  JSON.stringify(
    {
      package: getDemoVictimName(),
      seededUsersDefined: DEFAULT_DEMO_USERS.map((u) => ({ uid: u.uid, email: u.email })),
    },
    null,
    2,
  ),
);
