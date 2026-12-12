using System.Windows;
using Crypton.LogHunter.App.ViewModels;

namespace Crypton.LogHunter.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private void RemotePassword_Changed(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm) vm.SetPassword(RemotePassword.SecurePassword);
    }

    private void CopySample_Click(object sender, RoutedEventArgs e) => (DataContext as MainViewModel)?.CopySample();
}
