import { RouterProvider } from "react-router-dom";
import router from "./router";
import { ThemeProvider } from "./context/ThemeContext";
import ErrorBoundary from "./components/layout/ErrorBoundary";

function App() {
  return (
    <ThemeProvider>
      <ErrorBoundary>
        <RouterProvider router={router} />
      </ErrorBoundary>
    </ThemeProvider>
  );
}

export default App;