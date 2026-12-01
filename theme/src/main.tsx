import { createRoot } from "react-dom/client";
import { KcPage } from "./kc.gen";
import "./theme.css";

const { kcContext } = window;
if (kcContext) createRoot(document.getElementById("root")!).render(<KcPage kcContext={kcContext} />);
