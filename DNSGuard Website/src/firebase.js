
import { initializeApp } from "firebase/app";
import { getAuth } from "firebase/auth";
import { getFirestore } from "firebase/firestore";
import { getFunctions, connectFunctionsEmulator } from "firebase/functions";
import { connectAuthEmulator } from "firebase/auth";
import { connectFirestoreEmulator } from "firebase/firestore";

const firebaseConfig = {
  apiKey: "AIzaSyClfyEMNfIqv2CMUb-AvqG31Xr4Ah4zJcE",
  authDomain: "dnsguard-9e0e1.firebaseapp.com",
  projectId: "dnsguard-9e0e1",
  storageBucket: "dnsguard-9e0e1.firebasestorage.app",
  messagingSenderId: "1033467798830",
  appId: "1:1033467798830:web:20a7d5deab73a9f76946bf",
  measurementId: "G-8E0BKM1M5H"
};

const app = initializeApp(firebaseConfig);

export const auth = getAuth(app);
export const db = getFirestore(app);
export const functions = getFunctions(app, "asia-southeast1");

if (
  import.meta.env.VITE_USE_FIREBASE_EMULATORS !== "false" &&
  import.meta.env.DEV
) {
  // Ports match firebase.json; the VITE_*_EMULATOR_PORT overrides are only
  // needed when the emulators run on other ports.
  const emulatorPort = (name, fallback) =>
    Number(import.meta.env[`VITE_${name}_EMULATOR_PORT`]) || fallback;
  connectAuthEmulator(auth, `http://127.0.0.1:${emulatorPort("AUTH", 9099)}`, {
    disableWarnings: true,
  });
  connectFirestoreEmulator(db, "127.0.0.1", emulatorPort("FIRESTORE", 8080));
  connectFunctionsEmulator(functions, "127.0.0.1", emulatorPort("FUNCTIONS", 5001));
}
