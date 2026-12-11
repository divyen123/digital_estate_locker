import Footer from "../components/Footer";
import Navbar from "../components/Navbar";

/**
 * Shared application shell pairing semantic landmarks (<header>, <main>, <footer>).
 */
export default function MainLayout({ children }) {
  return (
    <div className="flex min-h-dvh flex-col">
      <Navbar />
      <main id="main-content" tabIndex={-1} className="flex-1 outline-none">
        {children}
      </main>
      <Footer />
    </div>
  );
}
