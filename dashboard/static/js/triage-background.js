/* Triage keeps its route-specific entry point; the ambient renderer is shared. */
window.TriageBackground = window.SOCAmbientBG;
if (window.TriageBackground) window.TriageBackground.init();
