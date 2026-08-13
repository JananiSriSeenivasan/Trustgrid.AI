function NotFound() {
  return (
    <div className="min-h-[70vh] flex flex-col items-center justify-center text-center px-6">
      <h1 className="text-5xl font-semibold mb-4">404</h1>
      <p className="text-xl mb-2">Page not found.</p>
      <p className="max-w-xl text-slate-500">
        The route you followed does not exist. Use the sidebar or header navigation to return to a valid page.
      </p>
    </div>
  );
}

export default NotFound;
