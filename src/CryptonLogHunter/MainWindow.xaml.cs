using System.Windows;
using Crypton.LogHunter.App.ViewModels;

namespace Crypton.LogHunter.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private void CopySample_Click(object sender, RoutedEventArgs e) => (DataContext as MainViewModel)?.CopySample();
}
