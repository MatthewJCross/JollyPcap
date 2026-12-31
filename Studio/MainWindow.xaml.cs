using System.ComponentModel;
using System.Windows;
using JollyPcapStudio.ViewModels;

namespace JollyPcapStudio
{
    public partial class MainWindow : Window
    {
        private readonly MainViewModel _viewModel = new();
        private bool _closing;
        private bool _allowClose;

        public MainWindow()
        {
            InitializeComponent();
            DataContext = _viewModel;
        }

        private void MinimizeWindow(object sender, RoutedEventArgs e)
        {
            WindowState = WindowState.Minimized;
        }

        private void MaximizeWindow(object sender, RoutedEventArgs e)
        {
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        }

        private void CloseWindow(object sender, RoutedEventArgs e)
        {
            Close();
        }

        private async void OnClosing(object? sender, CancelEventArgs e)
        {
            if (_allowClose)
            {
                return;
            }

            e.Cancel = true;
            if (_closing)
            {
                return;
            }

            if (_viewModel.Busy)
            {
                MessageBox.Show(this, "Please wait for the current device operation to complete, then close again.", Title, MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            // Await the capture worker and close its device handle before exit.
            _closing = true;
            // Leave the original Closing event before invoking Close again.
            await Task.Yield();
            await _viewModel.ShutdownAsync();
            _allowClose = true;
            Close();
        }
    }
}
